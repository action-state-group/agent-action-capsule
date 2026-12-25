"""The record-keys/v1 extension of the Evidence Bundle (-05).

The ML-DSA public keys a Bundle's record signatures name. The twin of
``go/bundle/record_keys.go``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from . import cosekey
from .producer_envelope import envelope_header

RECORD_KEYS_KIND = "record-keys/v1"
KEY_FROM_CALLER = "caller"
KEY_FROM_BUNDLE = "bundle"

_MAX_RECORD_KEYS = 16
# The longest hex an ML-DSA-87 COSE_Key and a Producer Envelope (8192 octets)
# can be: nothing longer is decoded here.
_MAX_KEY_HEX = 2 * (2592 + 16)
_MAX_ENVELOPE_HEX = 2 * 8192
_HEX = re.compile(r"(?:[0-9a-f]{2})+")


@dataclass(frozen=True)
class IgnoredKey:
    """An entry of ``cose_keys`` that was not used."""

    index: int
    reason: str  # "malformed", "duplicate" or "unnamed"


@dataclass(frozen=True)
class RecordKeys:
    """What a record-keys/v1 block held that was not used.

    The block never fails a record or the Bundle.
    """

    #: Not an object with a ``cose_keys`` array of one to 16 entries.
    malformed_block: bool = False
    ignored: tuple[IgnoredKey, ...] = ()


def _header_of(record: object) -> tuple[int, bytes] | None:
    """The protected alg and kid of a record's envelope, verifying nothing."""
    signature = record.get("signature") if isinstance(record, Mapping) else None
    if not isinstance(signature, str) or len(signature) > _MAX_ENVELOPE_HEX:
        return None
    # A record's signature may be in either case of hex.
    if not _HEX.fullmatch(signature.lower()):
        return None
    return envelope_header(bytes.fromhex(signature))


def _carried_key(entry: object) -> cosekey.Key | None:
    """An entry that is the lowercase hex of an ML-DSA-65 or ML-DSA-87 public
    COSE_Key holding exactly kty, alg and pub, deterministically encoded."""
    if not isinstance(entry, str) or len(entry) > _MAX_KEY_HEX or not _HEX.fullmatch(entry):
        return None
    data = bytes.fromhex(entry)
    try:
        key = cosekey.parse(data)
    except (ValueError, TypeError, RecursionError):
        return None
    # The thumbprint is over the deterministic kty, alg, pub encoding, so an
    # entry holding anything else does not hash to it.
    if key.kty != cosekey.KTY_AKP or cosekey.thumbprint(key, "sha256") != hashlib.sha256(data).digest():
        return None
    return key


def _selects(key: cosekey.Key, header: tuple[int, bytes] | None) -> bool:
    """Whether an envelope with this header names ``key``."""
    return header is not None and header[0] == key.alg and cosekey.select(header[1], [key]) is not None


def read_record_keys(bundle: Mapping[str, object]) -> tuple[list[cosekey.Key], RecordKeys | None]:
    """The block's keys that a record signature names, and what was ignored.

    The report is ``None`` when the Bundle carries no such block.
    """
    extensions = bundle.get("extensions")
    if not isinstance(extensions, Mapping) or RECORD_KEYS_KIND not in extensions:
        return [], None
    block = extensions[RECORD_KEYS_KIND]
    entries = block.get("cose_keys") if isinstance(block, Mapping) else None
    if not isinstance(entries, list) or not 1 <= len(entries) <= _MAX_RECORD_KEYS:
        return [], RecordKeys(malformed_block=True)
    records = bundle.get("records")
    headers = {_header_of(r) for r in (records if isinstance(records, list) else [])}
    keys: list[cosekey.Key] = []
    ignored: list[IgnoredKey] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        key = _carried_key(entry)
        if key is None:
            ignored.append(IgnoredKey(index, "malformed"))
        elif entry in seen:
            ignored.append(IgnoredKey(index, "duplicate"))
        else:
            seen.add(entry)
            if any(_selects(key, header) for header in headers):
                keys.append(key)
            else:
                ignored.append(IgnoredKey(index, "unnamed"))
    return keys, RecordKeys(ignored=tuple(ignored))


_MLDSA = (cosekey.ALG_MLDSA65, cosekey.ALG_MLDSA87)


def key_lists(
    caller: Sequence[cosekey.Key], carried: Sequence[cosekey.Key]
) -> list[tuple[cosekey.Key, Sequence[cosekey.Key]]]:
    """Each carried key with the list to grade a record naming it under: the
    caller's, then it. Built once, so no record copies the caller's keys."""
    return [(key, [*caller, key]) for key in carried]


def record_keys_for(
    record: object,
    caller: Sequence[cosekey.Key],
    lists: Sequence[tuple[cosekey.Key, Sequence[cosekey.Key]]],
) -> Sequence[cosekey.Key]:
    """The keys to grade ``record`` under: the caller's, then the carried key
    its envelope names, if any. The first match is used, so the caller's wins."""
    if not lists:
        return caller
    header = _header_of(record)
    return next((keys for key, keys in lists if _selects(key, header)), caller)


def key_source(record: object, caller: Sequence[cosekey.Key]) -> str | None:
    """Who supplied the key of a record signature that verified: ``None`` for an
    envelope that names no ML-DSA key."""
    header = _header_of(record)
    if header is None or header[0] not in _MLDSA:
        return None
    return KEY_FROM_CALLER if cosekey.select(header[1], caller) is not None else KEY_FROM_BUNDLE


def _akp_key(key: cosekey.Key) -> bytes:
    """The deterministically encoded COSE_Key of an ML-DSA public key, holding
    exactly kty, alg and pub: the octets its thumbprint is computed over."""
    # {1: 7, 3: alg, -1: pub}; alg is -49 or -50, pub over 255 octets.
    head = bytes((0xA3, 0x01, cosekey.KTY_AKP, 0x03, 0x38, -1 - key.alg, 0x20, 0x59))
    return head + len(key.pub).to_bytes(2, "big") + key.pub


def add_record_keys(bundle: dict[str, object], candidates: Sequence[cosekey.Key]) -> list[str]:
    """Add record-keys/v1: each of the caller's ML-DSA keys that a carried
    record's signature names, once, in the order the records first name them.
    No block when none is named. Past 16 keys the rest are left out and their
    kids returned: a reader treats their records as with no block."""
    entries: list[str] = []
    left_out: list[str] = []
    seen: set[str] = set()
    for record in bundle.get("records") or ():
        header = _header_of(record)
        if header is None:
            continue
        alg, kid = header
        key = cosekey.select(kid, candidates)
        if key is None or key.kty != cosekey.KTY_AKP or key.alg != alg:
            continue
        text = _akp_key(key).hex()
        if text in seen:
            continue
        seen.add(text)
        if len(entries) < _MAX_RECORD_KEYS:
            entries.append(text)
        else:
            left_out.append(kid.hex())
    if entries:
        bundle["extensions"] = {**bundle.get("extensions", {}), RECORD_KEYS_KIND: {"cose_keys": entries}}
    return left_out
