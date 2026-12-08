# SPDX-License-Identifier: BSD-3-Clause
"""ML-DSA Producer Envelopes for tests."""
from __future__ import annotations

import pytest

from agent_action_capsule import cosekey


def ml_dsa_envelope(capsule_id: str, alg: int, hash_name: str = "sha256") -> tuple[bytes, cosekey.Key, bytes]:
    """An envelope over ``capsule_id`` from a fresh key, with that key and the
    ``kid`` (its thumbprint under ``hash_name``) the envelope carries."""
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    if not cosekey.mldsa_available(alg):
        pytest.skip("no ML-DSA backend")
    import cbor2

    private = {-49: mldsa.MLDSA65PrivateKey, -50: mldsa.MLDSA87PrivateKey}[alg].generate()
    key = cosekey.Key(cosekey.KTY_AKP, alg, 0, private.public_key().public_bytes_raw())
    kid = cosekey.thumbprint(key, hash_name)
    protected = cbor2.dumps({1: alg, 3: "application/agent-action-capsule-id", 4: kid}, canonical=True)
    payload = bytes.fromhex(capsule_id)
    signature = private.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature])), key, kid
