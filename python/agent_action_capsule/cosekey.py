# SPDX-License-Identifier: BSD-3-Clause
"""Read the COSE_Key public keys a Producer Envelope is verified under.

Mirrors ``go/cosekey``: the keys, their COSE Key Thumbprints (RFC 9679) and the
signature check for the Producer Envelope algorithms (AAC -07, Signature
algorithms). Two key types are known: OKP with crv Ed25519 (RFC 9053) and AKP
for ML-DSA-65 and ML-DSA-87 (RFC 9964). ML-DSA verification uses
``cryptography>=48`` (47.0.0 has the module but its standard wheels carry no
ML-DSA backend, so a key cannot be loaded).

The algorithm table :data:`ALGORITHMS` is the one place that says which COSE
algorithms the profile accepts. Accepting a further algorithm later is one
entry here (plus its verification branch), not a change to the verifier.
"""
from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

import cbor2

KTY_OKP = 1
KTY_AKP = 7
CRV_ED25519 = 6

ALG_EDDSA = -8
ALG_MLDSA65 = -49
ALG_MLDSA87 = -50

MAX_KEY_BYTES = 8192


@dataclass(frozen=True)
class AlgorithmSpec:
    """What a COSE algorithm fixes: lengths of its signature, key and ``kid``."""

    name: str
    kty: int
    signature_size: int
    public_key_size: int
    kid_sizes: tuple[int, ...]


# One table for the Producer Envelope algorithms. For EdDSA the ``kid`` is the
# raw key; for ML-DSA it is a COSE Key Thumbprint, SHA-256 (32 bytes) or, for
# ML-DSA-87 only (CNSA 2.0 profile), SHA-384 (48 bytes).
ALGORITHMS: dict[int, AlgorithmSpec] = {
    ALG_EDDSA: AlgorithmSpec("EdDSA", KTY_OKP, 64, 32, (32,)),
    ALG_MLDSA65: AlgorithmSpec("ML-DSA-65", KTY_AKP, 3309, 1952, (32,)),
    ALG_MLDSA87: AlgorithmSpec("ML-DSA-87", KTY_AKP, 4627, 2592, (32, 48)),
}


@dataclass(frozen=True)
class Key:
    """One public COSE_Key. ``pub`` is the OKP x or the AKP pub parameter.

    ``alg`` is 0 when an OKP key carries none; an AKP key always carries one.
    """

    kty: int
    alg: int
    crv: int
    pub: bytes


class BackendUnavailable(RuntimeError):
    """This runtime cannot check the signature algorithm (no ML-DSA backend)."""


_LABEL_KTY, _LABEL_ALG, _LABEL_M1, _LABEL_M2, _LABEL_D = 1, 3, -1, -2, -4


def _is_int(value: object) -> bool:
    # bool is an int subclass and cbor2 turns 1.0 into a float, so test the type.
    return type(value) is int


def _check_heads(data: bytes) -> None:
    """Refuse an indefinite length or trailing bytes in well-formed ``data``."""
    offset, pending = 0, 1
    while pending:
        pending -= 1
        major, info = data[offset] >> 5, data[offset] & 31
        if info == 31:
            raise ValueError("indefinite-length CBOR is not allowed")
        width = {24: 1, 25: 2, 26: 4, 27: 8}.get(info, 0)
        argument = int.from_bytes(data[offset + 1 : offset + 1 + width], "big") if width else info
        offset += 1 + width
        if major in (2, 3):
            offset += argument
        elif major == 4:
            pending += argument
        elif major == 5:
            pending += 2 * argument
        elif major == 6:
            pending += 1
    if offset != len(data):
        raise ValueError("trailing CBOR data")


def parse(data: bytes) -> Key:
    """Decode one public COSE_Key; raise ``ValueError`` if it is not acceptable.

    A CBOR map with integer labels and definite lengths, kty OKP (crv Ed25519,
    a 32-byte x) or AKP (alg -49 or -50, pub of the length the alg fixes). Like
    the Go parser it does not require the shortest form of an argument. A key
    carrying private material is refused.
    """
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_KEY_BYTES:
        raise ValueError("COSE_Key size is invalid")
    data = bytes(data)
    try:
        if data[0] >> 5 != 5:
            raise ValueError("not a map")
        raw = cbor2.loads(data)
        _check_heads(data)
    except Exception as exc:  # noqa: BLE001 - any decode problem is one error
        raise ValueError(f"COSE_Key is not a map with integer labels: {exc}") from exc
    if not isinstance(raw, dict) or len(raw) > 16 or any(not _is_int(label) for label in raw):
        raise ValueError("COSE_Key is not a map with integer labels")
    if not _is_int(raw.get(_LABEL_KTY)):
        raise ValueError("COSE_Key kty (1) is missing or not an integer")
    kty = raw[_LABEL_KTY]
    alg = 0
    if _LABEL_ALG in raw:
        if not _is_int(raw[_LABEL_ALG]):
            raise ValueError("COSE_Key alg (3) is not an integer")
        alg = raw[_LABEL_ALG]
    if kty == KTY_OKP:
        if _LABEL_D in raw:
            raise ValueError("COSE_Key carries private key material (d)")
        if not _is_int(raw.get(_LABEL_M1)) or raw[_LABEL_M1] != CRV_ED25519:
            raise ValueError("OKP COSE_Key crv (-1) is not Ed25519 (6)")
        x = raw.get(_LABEL_M2)
        if not isinstance(x, bytes) or len(x) != 32:
            raise ValueError("OKP COSE_Key x (-2) is not 32 bytes")
        if alg not in (0, ALG_EDDSA):
            raise ValueError("OKP COSE_Key alg is not EdDSA (-8)")
        return Key(KTY_OKP, alg, CRV_ED25519, x)
    if kty == KTY_AKP:
        if _LABEL_M2 in raw:
            raise ValueError("COSE_Key carries private key material (priv)")
        spec = ALGORITHMS.get(alg)
        if spec is None or spec.kty != KTY_AKP:
            raise ValueError("AKP COSE_Key alg (3) is not ML-DSA-65 (-49) or ML-DSA-87 (-50)")
        pub = raw.get(_LABEL_M1)
        if not isinstance(pub, bytes) or len(pub) != spec.public_key_size:
            raise ValueError(f"AKP COSE_Key pub (-1) is not {spec.public_key_size} bytes")
        return Key(KTY_AKP, alg, 0, pub)
    raise ValueError(f"COSE_Key kty {kty} is not OKP (1) or AKP (7)")


def _head(major: int, n: int) -> bytes:
    m = major << 5
    if n < 24:
        return bytes([m | n])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([m | info]) + n.to_bytes(width, "big")
    raise ValueError("integer too large")


def _int(n: int) -> bytes:
    return _head(1, -1 - n) if n < 0 else _head(0, n)


def _bytes(b: bytes) -> bytes:
    return _head(2, len(b)) + b


def thumbprint(key: Key, algorithm: str) -> bytes | None:
    """The RFC 9679 COSE Key Thumbprint of ``key`` under ``sha256`` or ``sha384``.

    The hash of the deterministically encoded map of the key type's required
    parameters: kty, crv and x for OKP; kty, alg and pub for AKP (RFC 9964
    section 6). Keys are in bytewise order of their encodings: 1, 3, -1, -2.
    """
    if key.kty == KTY_OKP:
        encoded = b"\xa3" + b"\x01" + _int(KTY_OKP) + b"\x20" + _int(key.crv) + b"\x21" + _bytes(key.pub)
    elif key.kty == KTY_AKP:
        encoded = b"\xa3" + b"\x01" + _int(KTY_AKP) + b"\x03" + _int(key.alg) + b"\x20" + _bytes(key.pub)
    else:
        return None
    if algorithm not in ("sha256", "sha384"):
        return None
    return hashlib.new(algorithm, encoded).digest()


def thumbprint_hash(kid: bytes) -> str | None:
    """The hash a thumbprint ``kid`` of this length was computed with."""
    return {32: "sha256", 48: "sha384"}.get(len(kid))


def select(kid: bytes, candidates: Sequence[Key] | None) -> Key | None:
    """The candidate whose thumbprint, under the hash the kid length selects, is ``kid``."""
    algorithm = thumbprint_hash(kid)
    if algorithm is None:
        return None
    for candidate in candidates or ():
        if thumbprint(candidate, algorithm) == kid:
            return candidate
    return None


def mldsa_available(alg: int | None = None) -> bool:
    """Whether this runtime can check ML-DSA signatures (``alg`` -49 or -50, or both)."""
    for candidate in (alg,) if alg is not None else (ALG_MLDSA65, ALG_MLDSA87):
        try:
            _mldsa_public_key(candidate, bytes(ALGORITHMS[candidate].public_key_size))
        except BackendUnavailable:
            return False
        except Exception:  # noqa: BLE001 - a bad key is not a missing backend
            pass
    return True


def _mldsa_public_key(alg: int, pub: bytes):  # noqa: ANN202
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError as exc:
        raise BackendUnavailable("cryptography with ML-DSA support (>=48) is not installed") from exc
    cls = mldsa.MLDSA65PublicKey if alg == ALG_MLDSA65 else mldsa.MLDSA87PublicKey
    try:
        return cls.from_public_bytes(pub)
    except UnsupportedAlgorithm as exc:
        raise BackendUnavailable("this cryptography build has no ML-DSA backend") from exc


def verify(key: Key, alg: int, message: bytes, signature: bytes) -> bool:
    """Whether ``signature`` over ``message`` verifies under ``key`` for ``alg``.

    False, never an error, when ``alg`` does not fit the key: an OKP key
    verifies only EdDSA (-8) and an AKP key only its own alg. ML-DSA uses the
    empty context. A key or signature of the wrong length is False.
    Raises :class:`BackendUnavailable` only when the runtime cannot check the
    algorithm at all, which is not the same as a signature that fails.
    """
    spec = ALGORITHMS.get(alg)
    if spec is None or key.kty != spec.kty:
        return False
    if alg == ALG_EDDSA:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if len(key.pub) != spec.public_key_size:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(key.pub).verify(signature, message)
        except (InvalidSignature, ValueError):
            return False
        return True
    if key.alg != alg or len(key.pub) != spec.public_key_size or len(signature) != spec.signature_size:
        return False
    public = _mldsa_public_key(alg, key.pub)
    from cryptography.exceptions import InvalidSignature

    try:
        public.verify(signature, message)
    except InvalidSignature:
        return False
    return True
