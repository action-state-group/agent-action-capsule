# SPDX-License-Identifier: BSD-3-Clause
"""The Merkle Mountain Range functions the profile's CLL material uses (profile §6.2.1).

Written from the algorithms of the pinned MMR revision: ``index_height`` (§10),
``included_root`` (§6.2), ``peaks`` (§10.2) and ``consistent_roots`` (§8.1.1). Node positions are
one-based in the hash (``pos = index + 1``), and an interior node is
``SHA-256(pos as 8 big-endian octets || left || right)`` (§9.2).
"""
from __future__ import annotations

import hashlib
from collections.abc import Sequence

__all__ = ["index_height", "included_root", "peaks", "complete", "leaf_count", "consistent_roots", "leaf_value"]


def _all_ones(pos: int) -> bool:
    return pos != 0 and pos & (pos + 1) == 0


def index_height(i: int) -> int:
    """The height of the node at zero-based MMR index ``i``; leaves have height 0."""
    pos = i + 1
    while not _all_ones(pos):
        pos = pos - (1 << (pos.bit_length() - 1)) + 1
    return pos.bit_length() - 1


def _hash_pospair(pos: int, left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(pos.to_bytes(8, "big") + left + right).digest()


def included_root(i: int, node: bytes, proof: Sequence[bytes]) -> bytes:
    """The root reached from ``node`` at index ``i`` by the inclusion path ``proof``."""
    root, g = node, index_height(i)
    for sibling in proof:
        if index_height(i + 1) > g:
            i += 1
            root = _hash_pospair(i + 1, sibling, root)
        else:
            i += 2 << g
            root = _hash_pospair(i + 1, root, sibling)
        g += 1
    return root


def peaks(i: int) -> list[int]:
    """The indices of the peaks of the MMR whose last node is at index ``i``."""
    out: list[int] = []
    peak, size = 0, i + 1
    while size:
        highest = (1 << ((size + 1).bit_length() - 1)) - 1
        peak += highest
        out.append(peak - 1)
        size -= highest
    return out


def complete(size: int) -> bool:
    """Whether ``size`` nodes make a complete MMR; the empty one does."""
    return size == 0 or index_height(size) == 0


def leaf_count(size: int) -> int:
    """The number of leaves of a complete MMR of ``size`` nodes: a peak of height ``h`` covers
    ``2^h`` of them."""
    return sum(1 << index_height(i) for i in peaks(size - 1)) if size else 0


def consistent_roots(size_from: int, size_to: int, accumulator: Sequence[bytes],
                     proofs: Sequence[Sequence[bytes]]) -> list[bytes]:
    """The peaks of the MMR of ``size_to`` nodes that commit the peaks ``accumulator`` of the MMR of
    ``size_from`` nodes, given each old peak's consistency path (MMR §8.1.1). Raises ValueError
    unless the proof has exactly the shape the two sizes imply: an old peak above the split is a
    peak of the later MMR and has an empty path; every other one reaches the peak at the split
    height, by a path of that length difference, and all of those reach the same value.

    ``size_from == size_to`` is accepted, with every path empty; the caller decides whether a proof
    between equal sizes is allowed."""
    if not 1 <= size_from <= size_to or not complete(size_from) or not complete(size_to):
        raise ValueError("the tree sizes are not two complete MMR sizes in order")
    indices = peaks(size_from - 1)
    if not len(indices) == len(accumulator) == len(proofs):
        raise ValueError("peak count, path count and the earlier commitment's length differ")
    split = (leaf_count(size_from) ^ leaf_count(size_to)).bit_length() - 1
    roots: list[bytes] = []
    merged: bytes | None = None
    for index, peak, path in zip(indices, accumulator, proofs):
        height = index_height(index)
        if len(path) != max(split - height, 0):
            raise ValueError("a consistency path does not have the length the tree sizes imply")
        if height > split:
            roots.append(peak)
            continue
        root = included_root(index, peak, path)
        if merged is None:
            merged = root
            roots.append(root)
        elif merged != root:
            raise ValueError("consistency paths to one peak reach different values")
    return roots


_NO_METADATA = hashlib.sha256(b"").digest()


def leaf_value(i: int, entry: bytes) -> bytes:
    """The leaf at zero-based MMR index ``i`` for a logged entry, with empty ts-leaf-data (MMR §4.3;
    CLL §3; profile P-75): SHA-256(0x00 || pos || SHA-256("") || E), pos being i + 1 as 8
    big-endian octets."""
    return hashlib.sha256(b"\x00" + (i + 1).to_bytes(8, "big") + _NO_METADATA + entry).digest()
