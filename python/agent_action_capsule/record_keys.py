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


def record_keys_for(
    record: object, caller: Sequence[cosekey.Key], carried: Sequence[cosekey.Key]
) -> tuple[Sequence[cosekey.Key], str | None]:
    """The keys to grade ``record`` under, and where its ML-DSA key comes from.

    The caller's keys, with a carried key added only when the caller has none
    for the envelope's kid. The source counts only if the signature verifies;
    it is ``None`` for an envelope that names no ML-DSA key.
    """
    header = _header_of(record)
    # Only an ML-DSA kid is a thumbprint a key has to be matched to.
    if header is None or header[0] not in (cosekey.ALG_MLDSA65, cosekey.ALG_MLDSA87):
        return caller, None
    # The caller's keys are searched only where a carried key is named: any
    # other ML-DSA signature that verifies did so under one of theirs.
    named = next((key for key in carried if _selects(key, header)), None)
    if named is None or cosekey.select(header[1], caller) is not None:
        return caller, KEY_FROM_CALLER
    return [*caller, named], KEY_FROM_BUNDLE
