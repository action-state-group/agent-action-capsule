#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Python stdin/stdout adapter for scripts/evidence-request-interlock.sh.

Each command reads one JSON document and writes one compact, key-sorted JSON
document, so its output compares byte for byte with the Go and Rust adapters.

- ``classify``: ``[{id, binding, request_hex}]`` to
  ``[{id, reason, request_digest, well_formed}]``.
- ``refuse``: ``{seed_hex, issued_at, cases: [{id, request_hex, reason}]}``
  to ``[{id, refusal}]``.
- ``verify``: ``{public_key_hex, items: [{id, request_digest, refusal}]}`` to
  ``[{id, reason}]``; exits 1, listing each failure on stderr, if any refusal
  does not authenticate.
- ``envelope``: ``{seed_hex, issued_at, cases: [{id, binding, request_hex,
  subject, anchor_digest, artifact_hex, derivation?, freshness?,
  verification: [{kind, hex}]}]}`` to ``[{id, reply_hex}]``: the interop
  profile's artifact envelope (§6.2), signed.
- ``check-envelope``: ``[{id, binding, reply_hex}]`` to ``[{id}]``: each reply
  read as an envelope and verified offline; exits 1, listing each failure on
  stderr, if any does not verify.
- ``check-cll``: ``{log_keys: [{iss, sub, kid}], cases: [{id, binding,
  reply_hex}]}`` to ``[{id, failed}]``: each reply verified as an envelope,
  then its Checkpointed Local Log material checked (§6.2.1) with only the
  listed log keys trusted. ``failed`` is null when both pass, else the first
  check that did not: ``envelope``, ``inclusion``, ``consistency`` or
  ``other``. Each failure's reason goes to stderr as ``id: reason``.
- ``unavailable``: the cases of ``unavailable-window.json`` (-02 §4.7) to, per
  statement case, ``{id, recognized, why, registration_time}`` and, per
  display case, ``{id, state, shown_as, covered_by, labels}``.
"""
import json
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agent_action_capsule import evidence_request as er
from agent_action_capsule.interop_profile import PASS, TrustPolicy


class _SeedSigner:
    def __init__(self, seed: bytes):
        self._key = Ed25519PrivateKey.from_private_bytes(seed)
        self.key_id = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def sign(self, body: bytes):
        return self._key.sign(body).hex(), self.key_id


def classify(cases):
    out = []
    for case in cases:
        request = bytes.fromhex(case["request_hex"])
        try:
            er.parse_request(request, binding=case["binding"])
            reason = None
        except er.RequestError as e:
            reason = e.reason
        out.append({"id": case["id"], "request_digest": er.request_digest(request),
                    "well_formed": reason is None, "reason": reason})
    return out


def refuse(doc):
    signer = _SeedSigner(bytes.fromhex(doc["seed_hex"]))
    out = []
    for case in doc["cases"]:
        digest = er.request_digest(bytes.fromhex(case["request_hex"]))
        refusal = er.sign_refusal(digest, case["reason"], signer=signer, issued_at=doc["issued_at"])
        out.append({"id": case["id"], "refusal": refusal.to_dict()})
    return out


def verify(doc):
    """A refusal authenticates as the responder's answer to a request when it
    conforms, names the responder's key, verifies under it, and names the
    request's digest."""
    out, failures = [], []
    for item in doc["items"]:
        obj = item["refusal"]
        check = er.check_refusal(obj)
        ok = (check.conformant and obj.get("key_id") == doc["public_key_hex"]
              and obj.get("request_digest") == item["request_digest"])
        if ok:
            out.append({"id": item["id"], "reason": obj["reason"]})
        else:
            failures.append(f"{item['id']}: refusal does not authenticate")
    if failures:
        raise SystemExit("\n".join(failures))
    return out


def _subject(wire):
    ((form, content),) = wire.items()
    return er.Subject(form, tuple(content) if isinstance(content, list) else content)


def envelope(doc):
    signer = _SeedSigner(bytes.fromhex(doc["seed_hex"]))
    out = []
    for case in doc["cases"]:
        env = er.sign_envelope(
            bytes.fromhex(case["request_hex"]),
            _subject(case["subject"]),
            case["anchor_digest"],
            bytes.fromhex(case["artifact_hex"]),
            signer=signer,
            issued_at=doc["issued_at"],
            derivation=case.get("derivation"),
            freshness=case.get("freshness"),
            verification=[(v["kind"], bytes.fromhex(v["hex"])) for v in case.get("verification", [])],
        )
        out.append({"id": case["id"], "reply_hex": env.encode(case["binding"]).hex()})
    return out


def check_envelope(replies):
    out, failures = [], []
    for reply in replies:
        try:
            parsed = er.parse_reply(bytes.fromhex(reply["reply_hex"]), reply["binding"])
            if not isinstance(parsed, er.Envelope):
                raise er.VerificationError("the reply is not an envelope")
            parsed.verify()
        except er.VerificationError as exc:
            failures.append(f"{reply['id']}: {exc}")
            continue
        out.append({"id": reply["id"]})
    if failures:
        raise SystemExit("\n".join(failures))
    return out


def check_cll(doc):
    trust = TrustPolicy(log_keys=frozenset((k["iss"], k["sub"], k["kid"]) for k in doc["log_keys"]))
    # The procedure's own failure details name the step: 12 is the
    # checkpoint's own consistency proof, 13 the inclusion proof.
    steps = {"step 12": "consistency", "step 13": "inclusion"}
    out = []
    for case in doc["cases"]:
        envelope = er.parse_reply(bytes.fromhex(case["reply_hex"]), case["binding"])
        if not isinstance(envelope, er.Envelope):
            raise SystemExit(f"{case['id']}: the reply is not an envelope")
        failed = None
        try:
            envelope.verify()
        except er.VerificationError as exc:
            print(f"{case['id']}: {exc}", file=sys.stderr)
            failed = "envelope"
        else:
            report = er.check_cll_material(envelope, trust)
            if report.status != PASS:
                print(f"{case['id']}: {report.status}: {report.detail}", file=sys.stderr)
                failed = steps.get((report.detail or "").split(":")[0], "other")
        out.append({"id": case["id"], "failed": failed})
    return out


def _receipts(receipts):
    return [er.RegistrationReceipt(r["time"], r["accepted"]) for r in receipts]


def unavailable(cases):
    out = []
    for case in cases:
        if case["kind"] == "statement":
            reading = er.recognize_unavailable_window(case["statement"], _receipts(case["receipts"]),
                                                      case["responder_key"])
            out.append({"id": case["id"], "recognized": reading.recognized, "why": reading.why,
                        "registration_time": reading.registration_time})
            continue
        absence = case["absence"]
        state = er.record_outcome(absence["received"], window_open=absence["closed_at"] is None,
                                  refusal=er.RefusalCheck(True, True, True))
        shown = er.display_absence(
            state, [(s["id"], s["statement"], _receipts(s["receipts"])) for s in case["statements"]],
            responder_key=case["responder_key"], sent_at=absence["sent_at"], closed_at=absence["closed_at"])
        labels = {sid: {"reason_class": label.reason_class, "registration_time": label.registration_time,
                        "stated_afterwards": label.stated_afterwards, "stated_period": list(label.stated_period)}
                  for sid, label in shown.labels.items()}
        out.append({"id": case["id"], "state": shown.state, "shown_as": shown.shown_as,
                    "covered_by": list(shown.covered_by), "labels": labels})
    return out


def main() -> int:
    commands = {"classify": classify, "refuse": refuse, "verify": verify, "envelope": envelope,
                "check-envelope": check_envelope, "check-cll": check_cll, "unavailable": unavailable}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        print("usage: evidence_request_interlock.py " + "|".join(commands), file=sys.stderr)
        return 2
    result = commands[sys.argv[1]](json.load(sys.stdin))
    json.dump(result, sys.stdout, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
