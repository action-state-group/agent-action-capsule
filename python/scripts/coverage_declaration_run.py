#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Reading and re-signing the personal-agent History run the coverage declaration vectors are built from.

The run is ``vectors/coverage-declaration-v0/responder-run.json``, a frozen input recorded under
``evidence-interop/0``, which is superseded. ``load_run`` asks each exchange again under
``evidence-interop/3``: the request and the reply name it, and the key that signed the reply signs it
again. The Artifacts are the run's own. The keys are test keys derived from the public seed labels
below, which the run was signed with. The Basic level
generator reads its own copy of the same run through these helpers.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from generate_interop_profile_vectors import PROFILE, b64u, env_props, jcs, mapped, ref, sha, shx

HISTORY = "personal_history_basic/1"
J = "application/json"
# The id of the one recipient requirement a Basic level answer is evidence for.
REQUIREMENT = "r-deal-steps"

SEED_LABELS = {
    "holder": "personal-agent-history-profile-v0 conformance vectors: holder key",
    "holder-log": "personal-agent-history-profile-v0 conformance vectors: holder log key",
    "second-holder": "personal-agent-history-profile-v0 conformance vectors: second holder key",
}
PRIV = {name: Ed25519PrivateKey.from_private_bytes(sha(label.encode())) for name, label in SEED_LABELS.items()}
PUB = {name: k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex() for name, k in PRIV.items()}
KEY_NAMES = {public: name for name, public in PUB.items()}

# §6.2: the envelope members its signature covers, when present (IP §6.2).
SIGNED = ("profile", "request_digest", "subject", "derivation", "anchor", "artifact_digest", "verification",
          "responder", "issued_at")

HISTORY_PROPS = ["definition_form", "definition_binding", "selection_coverage", "single_signer",
                 "single_anchor", "artifact_form", "record_kinds"]


def load_run(path: Path) -> dict:
    run = json.loads(path.read_text(encoding="utf-8"))
    if run["holder_key"] != PUB["holder"] or run["checkpoints"][0]["log_key"]["kid"] != PUB["holder-log"]:
        raise SystemExit(f"{path}: the run's keys are not this corpus's test keys")
    for exchange in run["exchanges"]:
        request = {**json.loads(exchange["request"]["octets_text"]), "profile": PROFILE}
        exchange["request"] = {"media_type": J, "octets_text": jcs(request)}
        env = decode(exchange["reply"])
        digest = shx(jcs(request).encode())
        if "reason" in env:
            members = {"issued_at": env["issued_at"], "reason": env["reason"], "request_digest": digest}
            sig = PRIV[KEY_NAMES[env["key_id"]]].sign(jcs(members).encode()).hex()
            exchange["reply"] = carried({**env, **members, "sig": sig})
        else:
            exchange["reply"] = carried(resign(env, KEY_NAMES[env["responder"]], profile=PROFILE,
                                               request_digest=digest))
    return run


# ---------------------------------------------------------------------------
# Envelopes
# ---------------------------------------------------------------------------


def decode(reply: dict) -> dict:
    return json.loads(reply["octets_text"])


def artifact_of(env: dict) -> dict:
    a = env["artifact"]
    return json.loads(base64.urlsafe_b64decode(a + "=" * (-len(a) % 4)))


def resign(env: dict, key: str, *, artifact: dict | None = None, octets: bytes | None = None, **members: Any) -> dict:
    """The envelope with ``members`` replaced (and ``artifact``, as JCS octets, or the Artifact
    ``octets`` as given), signed by ``key``."""
    out = {k: v for k, v in env.items() if k != "sig"}
    out.update(members)
    out["responder"] = PUB[key]
    if artifact is not None:
        octets = jcs(artifact).encode()
    if octets is not None:
        out["artifact"], out["artifact_digest"] = b64u(octets), shx(octets)
    body = {k: out[k] for k in SIGNED if k in out}
    out["sig"] = PRIV[key].sign(jcs(body).encode()).hex()
    return out


def carried(env: dict) -> dict:
    return {"media_type": J, "octets_text": jcs(env)}


ACCEPTED_PROPS = env_props(verification_binding="NOT_PRESENT", anchor_inclusion="NOT_CHECKED")


def answered(env: dict, **over: str) -> dict:
    """One envelope's IP result (§6.1): its properties, its §6.1 acceptance and its IP §8 row."""
    props = dict(ACCEPTED_PROPS, **over)
    accepted = not over
    return {"message_type": "envelope", "subject": env["subject"], "properties": props, "accepted": accepted,
            "requirements": {REQUIREMENT: mapped("envelope-4" if accepted else "envelope-2")},
            "claim": {"evidence": [ref(env["artifact_digest"])], "proofs": []}}


def history_props(**over: str) -> dict:
    props = dict.fromkeys(HISTORY_PROPS, "PASS")
    props.update(over)
    return props
