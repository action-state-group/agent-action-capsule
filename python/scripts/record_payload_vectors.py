#!/usr/bin/env python3
"""The record_payload/1 and checkpoint-form corpora of vectors/evidence-request/.

Each case is one whole exchange a requester checks with what it holds: the request as sent, the
reply as received, the pinned responder key, the checkpoint keys its policy accepts, the pinned
anchor and, in some cases, the record's header. The steps are those of
``spec/interop-profile-v3.md`` §6.2.1 and §6.2.3, which follow
``spec/draft-mih-agent-evidence-request-05.md`` "The Record Payload".

``record-payload.json`` varies the answer; ``checkpoint-forms.json`` varies only the checkpoint, so
one runner per language reads both. Every negative is an otherwise valid exchange, freshly signed,
that fails the one step it names. ``generate_evidence_request_vectors.py`` writes both files and
lists them in the directory's manifest.

ML-DSA signing is randomized, so a committed ML-DSA signature is kept for as long as the octets it
signs stay the same (``mldsa_signatures``), and made anew when they change.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import generate_interop_profile_vectors as ip

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vectors" / "evidence-request"
DRAFT = "draft-mih-agent-evidence-request-05"
DERIVATION = "record_payload/1"
ISS, SUB = "https://producer.example", "evidence-stream-1"
JSON, CBOR = "application/json", "application/cbor"
EDDSA, ED25519, MLDSA65, MLDSA87 = -8, -19, -49, -50
RESPONDER = ip.PUB["responder"]
ISSUED_AT = "2026-10-12T00:00:11Z"


def canon(value: Any) -> bytes:
    return ip.jcs(value).encode("utf-8")


# ---------------------------------------------------------------------------
# Records, headers and payloads
# ---------------------------------------------------------------------------

PAYLOAD = b"The order was placed.\n"
OTHER_PAYLOAD = b"The order was cancelled.\n"


def header(*commitments: str, **over: Any) -> dict:
    """An Evidence Layer header; only ``payload_commitments`` matters to the check."""
    return {"issued_at": "2026-10-11T23:59:00Z", "issuer": "agent@v1", "record_type": "decision",
            "payload_commitments": list(commitments), "retention_state": "RETAINED", **over}


def capsule(action: str, *, committed: str | None = None, carried: Any = None) -> bytes:
    """A Capsule preimage that commits a header by ``agent_input_digest``, carries one, or both."""
    record: dict[str, Any] = {
        "action_id": action, "action_type": "decide", "canonicalization_id": "jcs", "developer": "agent@v1",
        "disposition": {"approver": "policy", "decision": "accept", "human_disposed": False,
                        "verdict_class": "executed"},
        "format_version": "4", "operator": "ACME-CO", "spec_version": "draft-mih-scitt-agent-action-capsule-04",
        "timestamp": "2026-10-11T23:59:00Z",
    }
    if committed is not None:
        record["model_attestation"] = {"compute_attestation": {"agent_input_digest": committed}}
    if carried is not None:
        record["evidence_record_header"] = carried
    return canon(record)


HEADER = header(ip.shx(PAYLOAD))
OTHER_HEADER = header(ip.shx(PAYLOAD), issuer="agent@v2")
ZERO_HEADER = header()
TWO_HEADER = header(ip.shx(PAYLOAD), ip.shx(OTHER_PAYLOAD))
EMPTY_HEADER = header(ip.shx(b""))


def _duplicated(preimage: bytes) -> bytes:
    """``preimage`` with its first member repeated: JSON a lenient parser still reads."""
    first = preimage[1:preimage.index(b",") + 1]
    return b"{" + first + preimage[1:]


def _with_member(preimage: bytes, member: bytes) -> bytes:
    """``preimage`` with one more member, its octets as given."""
    return preimage[:-1] + b"," + member + b"}"


RECORDS = {
    "commits": capsule("committed-header", committed=ip.json_digest(HEADER)),
    "carries": capsule("carried-header", carried=HEADER),
    "carries-input": capsule("carried-header-other-input", committed=ip.shx(b"an input, not a header"), carried=HEADER),
    "both-same": capsule("both-same-header", committed=ip.json_digest(HEADER), carried=HEADER),
    "both-different": capsule("both-different-headers", committed=ip.json_digest(OTHER_HEADER), carried=HEADER),
    "none": capsule("no-header"),
    "zero": capsule("zero-commitments", committed=ip.json_digest(ZERO_HEADER)),
    "two": capsule("two-commitments", committed=ip.json_digest(TWO_HEADER)),
    "empty": capsule("empty-payload", committed=ip.json_digest(EMPTY_HEADER)),
    "duplicated": _duplicated(capsule("duplicate-member", committed=ip.json_digest(HEADER))),
    "other-numbers": _with_member(capsule("other-numbers", committed=ip.json_digest(HEADER)), b'"x_scores":[1.5,-3,1e999]'),
    "not-a-number": _with_member(capsule("not-a-number", committed=ip.json_digest(HEADER)), b'"x_scores":NaN'),
    "surrogate": _with_member(capsule("surrogate", committed=ip.json_digest(HEADER)), b'"x_note":"\\ud800"'),
    "header-minus-zero": _with_member(capsule("header-minus-zero"), b'"evidence_record_header":'
                                      + canon(HEADER)[:-1] + b',"x_step":-0}'),
    "header-number": _with_member(capsule("header-number"), b'"evidence_record_header":'
                                  + canon(HEADER)[:-1] + b',"x_step":-1}'),
}
NAMES = list(RECORDS)
RECORD = {name: ip.shx(preimage) for name, preimage in RECORDS.items()}
LOG = ip.build_log([ip.sha(p) for p in RECORDS.values()], 3, SUB)
ANCHOR = ip.shx(LOG["checkpoint"])
# The same log at an earlier size, for an answer under a checkpoint the request did not pin.
EARLIER = ip.build_log([ip.sha(p) for p in RECORDS.values()][:7], 3, SUB)

# The same entries in a log of the superseded revisions' leaf.
OLDER_LEAF = ip.build_log([ip.sha(p) for p in RECORDS.values()], 3, SUB, ip.older_leaf)
# Three entries, the last of them a peak by itself, so its inclusion path is empty.
LONE_PEAK = ip.build_log([ip.sha(RECORDS[name]) for name in ("carries", "none", "commits")], 1, SUB)

# ---------------------------------------------------------------------------
# Checkpoint keys
# ---------------------------------------------------------------------------


def _committed() -> dict:
    path = OUT / "checkpoint-forms.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


_SIGNATURES: dict[str, str] = dict(_committed().get("mldsa_signatures", {}))
_USED: dict[str, str] = {}
MLDSA_SEEDS = {alg: ip.shx(f"evidence-interop/3 checkpoint forms: ML-DSA{-alg} key".encode())
               for alg in (MLDSA65, MLDSA87)}


def _mldsa_private(alg: int) -> Any:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    cls = mldsa.MLDSA65PrivateKey if alg == MLDSA65 else mldsa.MLDSA87PrivateKey
    return cls.from_seed_bytes(bytes.fromhex(MLDSA_SEEDS[alg]))


MLDSA_PUBLIC = {alg: _mldsa_private(alg).public_key().public_bytes_raw() for alg in MLDSA_SEEDS}


def _kid(alg: int) -> bytes:
    """The RFC 9679 SHA-256 thumbprint of the AKP key {1: 7, 3: alg, -1: pub}."""
    return ip.sha(ip.cbor({1: 7, 3: alg, -1: MLDSA_PUBLIC[alg]}))


def _sign(alg: int, tbs: bytes) -> bytes:
    if alg not in MLDSA_SEEDS:
        return bytes.fromhex(ip.sign("log", tbs))
    name = ip.shx(str(alg).encode() + b"\x00" + tbs)
    if name not in _SIGNATURES:
        _SIGNATURES[name] = _mldsa_private(alg).sign(tbs).hex()
    _USED[name] = _SIGNATURES[name]
    return bytes.fromhex(_SIGNATURES[name])


def log_key(alg: int) -> dict:
    if alg not in MLDSA_SEEDS:
        return {"iss": ISS, "sub": SUB, "kid": ip.PUB["log"]}
    return {"iss": ISS, "sub": SUB, "kid": _kid(alg).hex(), "alg": alg, "public_key": MLDSA_PUBLIC[alg].hex()}


def checkpoint(alg: int = EDDSA, *, head: dict | None = None, drop: tuple[str, ...] = (),
               unprotected: dict | None = None, **claims: Any) -> bytes:
    """The log's checkpoint with ``claims`` and ``head`` changed or ``drop`` left out, then signed."""
    protected = {**LOG["header"], 1: alg, 4: _kid(alg) if alg in MLDSA_SEEDS else bytes.fromhex(ip.PUB["log"]),
                 **(head or {})}
    body = {k: v for k, v in {**LOG["claims"], **claims}.items() if k not in drop}
    return ip.cose_sign1(protected, body, lambda tbs: _sign(alg, tbs), unprotected)


# ---------------------------------------------------------------------------
# Exchanges
# ---------------------------------------------------------------------------

_DEFAULT: Any = object()


def request(name: str, nonce: str, *, anchor: str = ANCHOR, subject: Any = None, derivation: str | None = DERIVATION,
            profile: str | None = ip.PROFILE) -> dict:
    r = {"coverage": {"expected_pin": anchor}, "nonce": nonce, "subject": subject or {"record": RECORD[name]}}
    if derivation is not None:
        r["derivation"] = derivation
    if profile is not None:
        r["profile"] = profile
    return r


def material(name: str, *, cp: bytes = LOG["checkpoint"], carried: Any = _DEFAULT, log: dict = LOG,
             proof_of: str | None = None) -> list[tuple[str, bytes]]:
    """The four kinds of §6.2.3; ``record-header`` only for a record that commits its header."""
    by_commitment = {"commits": HEADER, "zero": ZERO_HEADER, "two": TWO_HEADER, "empty": EMPTY_HEADER,
                     "duplicated": HEADER, "other-numbers": HEADER, "not-a-number": HEADER,
                     "surrogate": HEADER}
    if carried is _DEFAULT:
        carried = by_commitment.get(name)
    out = [("cll-checkpoint", cp), ("cll-inclusion-proof", ip.inclusion_proof(log, NAMES.index(proof_of or name))),
           ("record-preimage", RECORDS[name])]
    if carried is not None:
        out.append(("record-header", carried if isinstance(carried, bytes) else canon(carried)))
    return out


def envelope(req: bytes, name: str, artifact: bytes, mat: list[tuple[str, bytes]], media_type: str = JSON, *,
             signer: str | None = None, content: list[bytes] | None = None, **over: Any) -> bytes:
    """A signed answer (§6.2). ``over`` replaces signed members, None dropping one; ``content``
    replaces the carried material after signing."""
    body: dict[str, Any] = {
        "anchor": {"digest": ANCHOR}, "artifact_digest": ip.shx(artifact), "derivation": DERIVATION,
        "issued_at": ISSUED_AT, "profile": ip.PROFILE, "request_digest": ip.shx(req), "responder": RESPONDER,
        "subject": {"record": RECORD[name]}, "verification": [{"digest": ip.shx(b), "kind": k} for k, b in mat],
    }
    body.update(over)
    body = {k: v for k, v in body.items() if v is not None}
    sig = ip.sign(signer or "responder", canon(body))
    raw = ip.b64u if media_type == JSON else bytes
    return ip.encode(media_type, {**body, "sig": sig, "artifact": raw(artifact),
                                  "verification_content": [raw(b) for b in content or [b for _, b in mat]]})


def case(cid: str, section: str, description: str, req: bytes, reply: bytes, expect: dict, *,
         media_type: str = JSON, keys: list[dict] | None = None, held: Any = None, anchor: str = ANCHOR,
         **extra: Any) -> dict:
    out = {"id": cid, "section": section, "description": description,
           "inputs": {"request": ip.octets(media_type, req), "reply": ip.octets(media_type, reply),
                      "responder": RESPONDER, "log_keys": keys or [log_key(EDDSA)], "anchor": anchor}}
    if held is not None:
        out["inputs"]["held_header"] = held
    out.update(extra)
    out["expect"] = expect
    return out


def granted(payload: bytes) -> dict:
    return {"outcome": "payload", "payload_hex": payload.hex()}


def refused(reason: str) -> dict:
    return {"outcome": "refusal", "reason": reason}


def invalid(step: str, status: str | None = None) -> dict:
    """``step`` is the first check that fails; ``status`` is anchor_inclusion's, when it is reached."""
    return {"outcome": "invalid", "step": step, **({"anchor_inclusion": status} if status else {})}


ENV, PAY, CLL = "§6.2", "§6.2.3", "§6.2.1"


def record_payload_cases() -> list[dict]:
    n = iter(range(1, 1000))

    def req(name: str, **over: Any) -> bytes:
        return canon(request(name, f"p-{next(n):04d}", **over))

    def grant(cid: str, name: str, payload: bytes, why: str, **kw: Any) -> dict:
        r = req(name)
        return case(cid, PAY, why, r, envelope(r, name, payload, material(name)), granted(payload), **kw)

    def bad(cid: str, name: str, step: str, why: str, *, artifact: bytes = PAYLOAD, mat: list | None = None,
            section: str = PAY, held: Any = None, status: str | None = "FAIL", keys: list | None = None,
            **over: Any) -> dict:
        r = req(name)
        return case(cid, section, why, r, envelope(r, name, artifact, mat or material(name), **over),
                    invalid(step, status), held=held, keys=keys)

    out = [
        grant("granted-header-committed", "commits", PAYLOAD,
              "The record commits its header by agent_input_digest and the material carries the header."),
        grant("granted-header-carried", "carries", PAYLOAD, "The record carries its header; the material has no record-header."),
        grant("granted-header-carried-with-input-digest", "carries-input", PAYLOAD,
              "The record carries its header and its agent_input_digest commits something else, which is not a header "
              "the answer shows: one binding."),
        grant("granted-empty-payload", "empty", b"", "A payload of zero octets is answered like any other."),
        grant("granted-record-with-other-numbers", "other-numbers", PAYLOAD,
              "The record holds a fraction, a negative number and one beyond a double's range outside its header, which "
              "nothing here reads."),
        grant("granted-held-header", "commits", PAYLOAD, "The requester holds the same header.", held=HEADER),
    ]
    r = ip.cbor(request("commits", "p-cbor"))
    out.append(case("granted-cbor", PAY, "The same answer with both messages in CBOR.", r,
                    envelope(r, "commits", PAYLOAD, material("commits"), CBOR), granted(PAYLOAD), media_type=CBOR))

    mat = material("commits")
    older_anchor = ip.shx(OLDER_LEAF["checkpoint"])
    older_request = canon(request("commits", "p-older-leaf", anchor=older_anchor))
    lone_anchor = ip.shx(LONE_PEAK["checkpoint"])
    lone_request = canon(request("commits", "p-empty-path", anchor=lone_anchor))

    def empty_path(index: int) -> bytes:
        proof = ip.cbor([index, []])
        return envelope(lone_request, "commits", PAYLOAD,
                        [("cll-checkpoint", LONE_PEAK["checkpoint"]), ("cll-inclusion-proof", proof), mat[2], mat[3]],
                        anchor={"digest": lone_anchor})

    assert ip.inclusion_proof(LONE_PEAK, 2) == ip.cbor([3, []])
    out += [
        case("inclusion-with-an-empty-path", CLL, "The record is the log's last entry and a peak by itself.",
             lone_request, empty_path(3), granted(PAYLOAD), anchor=lone_anchor),
        case("inclusion-with-an-empty-path-at-another-index", CLL,
             "The same with the node index of the log's first entry, also a leaf below log_size. The leaf value commits "
             "the index, so it is not the peak.", lone_request, empty_path(0), invalid("step 13", "FAIL"),
             anchor=lone_anchor),
        bad("artifact-not-committed", "commits", "record_payload/1",
            "The artifact is another payload, its own digest correctly signed.", artifact=OTHER_PAYLOAD),
        bad("artifact-is-the-record", "commits", "record_payload/1",
            "The artifact is the record itself, as a plain record answer carries it.", artifact=RECORDS["commits"]),
        bad("header-substituted", "commits", "record_payload/1",
            "The carried record-header names the payload but is not the header the record commits.",
            mat=material("commits", carried=OTHER_HEADER)),
        bad("header-missing", "commits", "record_payload/1",
            "The record commits its header and the material has no record-header.", mat=material("commits", carried=None)),
        bad("header-not-json", "commits", "record_payload/1", "The record-header is not JSON.",
            mat=material("commits", carried=b"header")),
        bad("double-binding-same-header", "both-same", "record_payload/1",
            "The record commits a header and carries the same one."),
        bad("double-binding-different-header", "both-different", "record_payload/1",
            "The record carries one header and commits another, which the material carries.",
            mat=material("both-different", carried=OTHER_HEADER)),
        bad("header-carried-twice", "carries", "record_payload/1",
            "The record carries its header and the material carries it again.", mat=material("carries", carried=HEADER)),
        bad("no-header-bound", "none", "record_payload/1", "The record binds no header.",
            mat=material("none", carried=HEADER)),
        bad("zero-payload-commitments", "zero", "record_payload/1", "The header names no payload."),
        bad("two-payload-commitments", "two", "record_payload/1",
            "The header names two payloads, the artifact being the first."),
        bad("held-header-differs", "commits", "record_payload/1",
            "The requester holds another header for this record.", held=OTHER_HEADER),
        bad("preimage-duplicate-member", "duplicated", "record_payload/1",
            "The committed octets repeat a member, so which value they commit is ambiguous."),
        bad("preimage-not-json", "not-a-number", "record_payload/1", "The committed octets hold NaN, which is not JSON."),
        bad("header-number-outside-the-model", "header-number", "record_payload/1",
            "The record carries a header holding a negative number, which the profile's data model has no value for."),
        bad("preimage-unpaired-surrogate", "surrogate", "record_payload/1",
            "A text of the committed octets escapes an unpaired surrogate, which is no Unicode text."),
        bad("header-number-minus-zero", "header-minus-zero", "record_payload/1",
            "The record carries a header holding -0, which the profile's data model has no value for."),
        bad("preimage-of-another-record", "commits", "step 5", "The record-preimage is another committed record.",
            mat=[mat[0], mat[1], ("record-preimage", RECORDS["carries"]), mat[3]]),
        bad("preimage-missing", "commits", "step 3", "No record-preimage.", mat=[mat[0], mat[1], mat[3]],
            status="NOT_PRESENT"),
        bad("header-repeated", "commits", "step 3", "Two record-header entries.", mat=[*mat, mat[3]]),
        bad("kind-unknown", "commits", "step 3", "A material kind the profile does not define.",
            mat=[*mat, ("record-body", b"x")], status="NOT_CHECKED"),
        bad("inclusion-of-another-record", "commits", "step 13", "The inclusion proof is another record's.",
            section=CLL, mat=material("commits", proof_of="none")),
        case("inclusion-under-the-older-leaf", CLL,
             "The whole log, checkpoint and proof are built with the leaf SHA-256(0x00 || E), which does not commit the "
             "entry's position (P-75).", older_request,
             envelope(older_request, "commits", PAYLOAD, material("commits", cp=OLDER_LEAF["checkpoint"], log=OLDER_LEAF),
                      anchor={"digest": older_anchor}),
             invalid("step 13", "FAIL"), anchor=older_anchor),
        bad("anchor-not-the-carried-checkpoint", "commits", "step 6",
            "The envelope names the pinned anchor and carries another checkpoint of the log.",
            section=CLL, mat=material("commits", cp=EARLIER["checkpoint"], log=EARLIER)),
        bad("log-key-not-accepted", "commits", "step 9", "The policy accepts another key for this log.",
            section=CLL, keys=[{**log_key(EDDSA), "kid": ip.PUB["impostor"]}]),
    ]
    # The envelope itself (ER "Envelope Members", steps 1 to 5): nothing above is reached.
    r = req("commits")
    good = envelope(r, "commits", PAYLOAD, mat)
    out += [
        bad("envelope-anchor-not-pinned", "commits", "envelope", "The answer is under another checkpoint than the pin.",
            section=ENV, status=None, mat=material("commits", cp=EARLIER["checkpoint"], log=EARLIER),
            anchor={"digest": ip.shx(EARLIER["checkpoint"])}),
        case("envelope-another-request", ENV, "The answer names another request's digest.", r,
             envelope(req("commits"), "commits", PAYLOAD, mat), invalid("envelope")),
        bad("envelope-issued-at-leap-second", "commits", "envelope", "Its signed issued_at is a leap second (§5.2).",
            section=ENV, status=None, issued_at="2016-12-31T23:59:60Z"),
        bad("envelope-issued-at-year-0", "commits", "envelope", "Its signed issued_at is in year 0 (§5.2).",
            section=ENV, status=None, issued_at="0000-01-01T00:00:00Z"),
        bad("envelope-signature-invalid", "commits", "envelope", "Another key signed for the responder.",
            section=ENV, status=None, signer="impostor"),
        bad("envelope-responder-not-pinned", "commits", "envelope", "A valid signature by a key the requester did not pin.",
            section=ENV, status=None, signer="impostor", responder=ip.PUB["impostor"]),
        bad("envelope-material-altered", "commits", "envelope", "The record-header changed after signing.",
            section=ENV, status=None, content=[*(b for _, b in mat[:3]), canon(OTHER_HEADER)]),
        bad("envelope-another-derivation", "commits", "envelope", "The answer is to the plain record question.",
            section=ENV, status=None, derivation=None),
        bad("envelope-another-subject", "commits", "envelope", "The answer is about another record.",
            section=ENV, status=None, mat=material("carries"), subject={"record": RECORD["carries"]}),
        bad("envelope-retired-profile", "commits", "envelope", "The answer names a superseded profile.",
            section=ENV, status=None, profile=ip.OTHER_PROFILE),
        case("reply-not-json", ENV, "The reply is cut short.", r, good[:-1], invalid("envelope")),
    ]

    # Refusals. The requester sees the reason and nothing about why; responder_state says what made
    # the responder choose it (ER -05, "When the payload is not served").
    def no(cid: str, name: str, reason: str, state: str, *, r: bytes | None = None, expect: dict | None = None,
           **kw: Any) -> dict:
        r = r or req(name)
        return case(cid, "§6.3", state, r, ip.refusal(r, reason, kw.pop("issued_at", ISSUED_AT), **kw), expect or refused(reason),
                    responder_state=state)

    checkpoints = canon(request("commits", "p-checkpoints", subject={"checkpoints": None}))
    unnamed = canon(request("commits", "p-no-profile", profile=None))
    held = req("commits")
    r_cbor = ip.cbor(request("commits", "p-refusal-cbor"))
    out += [
        no("refused-payload-not-held", "commits", "no_such_subject", "The responder never held the payload."),
        no("refused-partial", "commits", "no_such_subject", "The payload's state is PARTIAL and no retention commitment covered it."),
        no("refused-withheld", "commits", "not_authorized", "The payload's state is WITHHELD."),
        no("refused-undisclosed-state", "commits", "policy_declined", "The store states nothing about whether the payload exists."),
        no("refused-retention-lapsed", "commits", "retention_expired", "The payload is DELETED after a retention commitment lapsed."),
        no("refused-withheld-after-lapse", "commits", "not_authorized", "The payload is WITHHELD after a retention commitment lapsed."),
        no("refused-uniform-not-held", "commits", "policy_declined", "The responder refuses uniformly and does not hold the payload."),
        no("refused-uniform-two-commitments", "two", "policy_declined",
           "The responder refuses uniformly, a record that has no answer to this question included."),
        no("refused-uniform-oversized", "commits", "capacity_exceeded",
           "The responder refuses uniformly; the answer it would grant is over its reply limit."),
        no("refused-signed-policy", "commits", "policy_declined", "The refusal signs the policy that declined.",
           signed_policy=ip.shx(b"a retention policy")),
        no("refusal-forged", "commits", "not_authorized", "Another key signed for the responder.", signer="impostor",
           expect=invalid("refusal")),
        no("refusal-issued-at-fraction", "commits", "not_authorized",
           "Its signed issued_at has fractional seconds, which the profile's time form has not (§5.2).",
           expect=invalid("refusal"), issued_at="2026-10-12T00:00:11.123Z"),
        no("refusal-issued-at-leap-second", "commits", "not_authorized",
           "Its signed issued_at is a leap second, which the profile's time form does not write (§5.2).",
           expect=invalid("refusal"), issued_at="2016-12-31T23:59:60Z"),
        no("refusal-issued-at-year-0", "commits", "not_authorized", "Its signed issued_at is in year 0 (§5.2).",
           expect=invalid("refusal"), issued_at="0000-01-01T00:00:00Z"),
        no("refusal-detail-not-text", "commits", "not_authorized", "detail, which is unsigned, is a number.",
           expect=invalid("refusal"), detail=5),
        case("refusal-detail-not-text-cbor", "§6.3", "The same refusal with both messages in CBOR.", r_cbor,
             ip.refusal(r_cbor, "not_authorized", ISSUED_AT, detail=5, media_type=CBOR), invalid("refusal"),
             media_type=CBOR),
        no("refusal-reason-unregistered", "commits", "payload_withheld", "The reason is not registered.",
           expect=invalid("refusal")),
        case("refusal-of-another-request", "§6.3", "The refusal names another request.", held,
             ip.refusal(req("commits"), "not_authorized", ISSUED_AT), invalid("refusal")),
        no("request-of-another-subject", "commits", "no_such_subject",
           "record_payload/1 answers only a record subject, so the requester may not ask it of checkpoints.",
           r=checkpoints, expect=invalid("request")),
        no("request-without-profile", "commits", "request_malformed",
           "The request names no profile: this is not the profile's question, whatever the reply says.",
           r=unnamed, expect=invalid("request"), detail=f"profiles supported: {ip.PROFILE}"),
    ]
    return out


def _misshapen_proofs() -> list[tuple[str, str, dict]]:
    """Checkpoint claims whose consistency proof reaches ``commitment`` when each old peak is only
    walked up its path, but does not have the shape the two sizes imply (MMR §8.1.1)."""
    # 3 leaves have peaks of heights 1 and 0; 7 leaves have peaks 2, 1 and 0; the split is 2.
    a, b, x = ip.sha(b"old peak 0"), ip.sha(b"old peak 1"), ip.sha(b"right peak")
    s, t, u = (ip.sha(b"path node %d" % k) for k in range(3))

    def claims(prev: int, new: int, old: list[bytes], paths: list[list[bytes]], roots: list[bytes],
               right: list[bytes]) -> dict:
        assert len(roots) + len(right) == len(ip.mmr_peaks(new - 1))
        return {"prev_size": prev, "log_size": new, "prev_commitment": b"".join(old),
                "commitment": b"".join([*roots, *right]), "consistency_proof": ip.cbor([prev, new, paths, right])}

    i, j = ip.mmr_peaks(3)
    paths = [[s], [t, u]]
    out = [("roots-disagree", "Two old peaks under one new peak reach different values, and right-peaks is one short.",
            claims(4, 11, [a, b], paths, [ip.included_root(i, a, paths[0]), ip.included_root(j, b, paths[1])], [x])),
           ("path-short", "Every path is empty although both old peaks are below the split.",
            claims(4, 11, [a, b], [[], []], [a, b], [x]))]
    # 5 leaves have peaks 2 and 0; 6 have 2 and 1: the first is a peak of both and its path must be empty.
    first, second = ip.mmr_peaks(7)
    paths = [[s], [t]]
    out.append(("path-not-empty", "The path of an old peak that is still a peak is not empty.",
                claims(8, 10, [a, b], paths, [ip.included_root(first, a, paths[0]), ip.included_root(second, b, paths[1])],
                       [])))
    return out


def checkpoint_cases() -> list[dict]:
    def c(cid: str, section: str, why: str, cp: bytes, expect: dict | None = None, *, keys: list | None = None,
          alg: int = EDDSA) -> dict:
        anchor = ip.shx(cp)
        r = canon(request("commits", f"c-{cid}", anchor=anchor))
        reply = envelope(r, "commits", PAYLOAD, material("commits", cp=cp), anchor={"digest": anchor})
        out = case(cid, section, why, r, reply, expect or granted(PAYLOAD), keys=keys or [log_key(alg)])
        out["inputs"]["anchor"] = anchor
        return out

    def flipped(cp: bytes) -> bytes:
        return cp[:-1] + bytes([cp[-1] ^ 1])

    peaks, before = LOG["commitment"], LOG["claims"]["prev_commitment"]
    size = LOG["claims"]["log_size"]
    paths = ip.cbor([p for p in peaks])  # the -01 form: a CBOR array of the peaks
    names = {EDDSA: "eddsa", ED25519: "ed25519", MLDSA65: "mldsa65", MLDSA87: "mldsa87"}
    out = []
    for alg, name in names.items():
        good = checkpoint(alg)
        out += [
            c(f"{name}-valid", CLL, f"A CLL -04 checkpoint signed with alg {alg}.", good, alg=alg),
            c(f"{name}-signature-invalid", CLL, f"Its signature with the last bit changed (alg {alg}).", flipped(good),
              invalid("step 10", "FAIL"), alg=alg),
        ]
    good = checkpoint()
    changed = good.replace(b"2026-10-12T00:00:00Z", b"2026-10-12T00:00:01Z")
    assert changed != good
    proof = LOG["claims"]["consistency_proof"]
    wrong_proof = proof[:-1] + bytes([proof[-1] ^ 1])
    shapes = _misshapen_proofs()
    f7 = invalid("step 7", "FAIL")
    f12 = invalid("step 12", "FAIL")
    out += [
        c("changed-after-signing", CLL, "issued_at changed after signing.", changed, invalid("step 10", "FAIL")),
        c("first-checkpoint", CLL, "A log's first checkpoint: prev_size 0, an empty prev_commitment and no proof.",
          checkpoint(prev_size=0, prev_commitment=b"", drop=("consistency_proof",))),
        c("equal-size", CLL, "The log did not grow: the same size and commitment, and no proof.",
          checkpoint(prev_size=size, prev_commitment=b"".join(peaks), drop=("consistency_proof",))),
        c("without-leaf-count", CLL, "leaf_count is optional.", checkpoint(drop=("leaf_count",))),
        c("commitment-cbor-array", CLL, "commitment in the CLL -01 form, a CBOR array of the peaks.",
          checkpoint(commitment=paths), f7),
        c("prev-commitment-cbor-array", CLL, "prev_commitment in the CLL -01 form.",
          checkpoint(prev_commitment=ip.cbor([before[i:i + 32] for i in range(0, len(before), 32)])), f7),
        c("peak-missing", CLL, "One peak fewer than log_size has.", checkpoint(commitment=b"".join(peaks[:-1])), f7),
        c("peak-extra", CLL, "One peak more than log_size has.", checkpoint(commitment=b"".join([*peaks, peaks[-1]])), f7),
        c("peak-cut-short", CLL, "commitment is not a multiple of 32 octets.", checkpoint(commitment=b"".join(peaks)[:-1]), f7),
        c("log-size-incomplete", CLL, "log_size is not the size of a complete MMR.",
          checkpoint(log_size=size - 1, drop=("leaf_count",)), f7),
        c("leaf-count-wrong", CLL, "leaf_count is not the number of entries at log_size.",
          checkpoint(leaf_count=LOG["claims"]["leaf_count"] + 1), f7),
        c("unprotected-header", CLL, "The unprotected header is not empty.", checkpoint(unprotected={4: b"x"}), f7),
        c("own-consistency-proof-invalid", CLL,
          "The checkpoint's own consistency_proof does not reach its commitment; freshly signed.",
          checkpoint(consistency_proof=wrong_proof), f12),
        c("own-consistency-proof-absent", CLL, "The log grew from prev_size and there is no consistency_proof.",
          checkpoint(drop=("consistency_proof",)), f12),
        c("own-consistency-proof-unexpected", CLL, "A first checkpoint with a consistency_proof.",
          checkpoint(prev_size=0, prev_commitment=b""), f12),
        c("equal-size-other-commitment", CLL, "The log did not grow and the commitment changed.",
          checkpoint(prev_size=size, prev_commitment=b"".join([*peaks[:-1], bytes(32)]), drop=("consistency_proof",)), f12),
        *(c(f"own-consistency-{name}", CLL, why, checkpoint(drop=("leaf_count",), **claims), f12) for name, why, claims in shapes),
        c("issued-at-offset", CLL, "issued_at with an offset is a time.",
          checkpoint(issued_at="2026-10-12T01:30:00+01:30")),
        c("issued-at-offset-24-hours", CLL, "issued_at has the offset +24:00, which RFC 3339 does not have.",
          checkpoint(issued_at="2026-10-12T00:00:00+24:00"), f7),
        c("issued-at-offset-60-minutes", CLL, "issued_at has the offset +00:60, which RFC 3339 does not have.",
          checkpoint(issued_at="2026-10-12T00:00:00+00:60"), f7),
        c("issued-at-leap-past-9999", CLL, "issued_at is a leap second whose instant is in year 10000.",
          checkpoint(issued_at="9999-12-31T23:59:60Z"), f7),
        c("issued-at-leap-second", CLL, "issued_at is a leap second, an RFC 3339 time.",
          checkpoint(issued_at="2016-12-31T23:59:60Z")),
        c("issued-at-leap-and-offset", CLL, "A leap second at the end of year 9999 whose offset keeps its instant in it.",
          checkpoint(issued_at="9999-12-31T23:59:60+01:00")),
        c("issued-at-offset-past-9999", CLL, "issued_at has an offset that puts its instant in year 10000.",
          checkpoint(issued_at="9999-12-31T23:59:59-01:00"), f7),
        c("issued-at-offset-before-1", CLL, "issued_at has an offset that puts its instant in year 0.",
          checkpoint(issued_at="0001-01-01T00:00:00+01:00"), f7),
        c("issued-at-year-0", CLL, "issued_at is in year 0, which the profile's readers do not represent.",
          checkpoint(issued_at="0000-12-31T23:59:59Z"), f7),
        c("eddsa-key-given-in-full", CLL, "The policy also gives the Ed25519 public key, which is the kid.",
          checkpoint(), keys=[{**log_key(EDDSA), "alg": EDDSA, "public_key": ip.PUB["log"]}]),
        c("eddsa-key-given-without-alg", CLL, "The policy gives the Ed25519 public key and no alg.",
          checkpoint(), keys=[{**log_key(EDDSA), "public_key": ip.PUB["log"]}]),
        c("eddsa-key-given-is-another", CLL, "The policy accepts the kid and gives another Ed25519 public key for it.",
          checkpoint(), invalid("step 10", "FAIL"),
          keys=[{**log_key(EDDSA), "alg": EDDSA, "public_key": ip.PUB["impostor"]}]),
        c("critical-header", CLL, "A critical header parameter.", checkpoint(head={2: [99], 99: 1}),
          invalid("step 8", "NOT_CHECKED")),
        c("algorithm-unknown", CLL, "alg -7 (ES256) is none of the four.", checkpoint(head={1: -7}),
          invalid("step 8", "NOT_CHECKED")),
        c("mldsa65-key-not-listed", CLL, "The policy accepts only the Ed25519 key.", checkpoint(MLDSA65),
          invalid("step 9", "FAIL")),
        c("mldsa65-under-mldsa87-key", CLL, "The policy's kid is the checkpoint's, but the key it gives is another.",
          checkpoint(MLDSA65), invalid("step 10", "FAIL"),
          keys=[{**log_key(MLDSA87), "kid": _kid(MLDSA65).hex()}]),
    ]
    return out


def corpora() -> dict[str, dict]:
    """File name to corpus, without the ``draft`` and ``provenance`` members the caller adds."""
    forms = checkpoint_cases()
    common = {
        "profile": ip.PROFILE, "spec": ip.SPEC,
        "test_keys": "TEST-ONLY. Ed25519 seeds are SHA-256 of a public label (vectors/interop-profile-v3/vectors.json)"
                     "; ML-DSA seeds are in checkpoint-forms.json.",
    }
    return {
        "record-payload.json": {
            "corpus": "record-payload",
            "description": "record_payload/1: whole replies a requester checks. outcome is payload, refusal or "
                           "invalid; step is the first check that fails.",
            **common, "cases": record_payload_cases()},
        "checkpoint-forms.json": {
            "corpus": "checkpoint-forms",
            "description": "CLL -04 checkpoints, each the anchor of one record_payload/1 reply that is otherwise "
                           "valid. Same case form as record-payload.json.",
            **common, "mldsa_seeds": {str(a): s for a, s in MLDSA_SEEDS.items()},
            "mldsa_signatures": dict(sorted(_USED.items())), "cases": forms},
    }
