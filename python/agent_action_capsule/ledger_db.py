# SPDX-License-Identifier: BSD-3-Clause
"""Read a ``ledger.db`` ledger directory for ``verify --store``.

The layout is capsule-emit's ``docs/ledger-db.md`` (format version 1): a CLL
SQLite log, an artifact store and the ``emit_*`` tables in one file. This is a
reader of that document with the standard library only; capsule-emit is not a
dependency. It checks that each body belongs to its leaf and that an artifact
record matches its checksums. It does not verify Producer Envelopes.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import sqlite3
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .canonical import loads_bounded

DB_FILENAME = "ledger.db"
FORMAT_VERSION = "1"
#: The CLL ``log_id`` and the artifact store ``namespace`` of a ledger.db.
LEDGER_ID = "ledger"
_HEX64 = re.compile(r"[0-9a-f]{64}")


class LedgerDbError(ValueError):
    """The ``ledger.db`` cannot be read as a whole ledger: nothing is verified."""


@dataclass(frozen=True)
class Leaf:
    """One leaf in log order: its body parsed, or why the body is refused."""

    seq: int
    item: Any = None
    problem: str | None = None


def _connect(db: Path, *, immutable: bool) -> sqlite3.Connection:
    uri = f"file:{quote(str(db))}?mode=ro" + ("&immutable=1" if immutable else "")
    conn = sqlite3.connect(uri, uri=True, isolation_level=None)
    try:
        conn.execute("BEGIN")
        # The first read starts the transaction and opens the WAL.
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
    except BaseException:
        conn.close()
        raise
    return conn


def _reject_constant(token: str) -> None:
    raise ValueError(f"{token} is not JSON")


def _unique(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate member")
    return obj


_MOUNTINFO = "/proc/self/mountinfo"
_FDINFO = "/proc/self/fdinfo"


def _on_read_only_filesystem(db: Path) -> bool:
    """Whether the ``db`` file is on a read-only filesystem, where nothing can
    write it. Permission bits do not show that, and the file itself is asked,
    not its directory: one file can be mounted from a writable filesystem."""
    if not hasattr(os, "statvfs") or not os.statvfs(db).f_flag & os.ST_RDONLY:
        return False
    return not sys.platform.startswith("linux") or _superblock_read_only(db)


def _superblock_read_only(db: Path) -> bool:
    """Linux sets ``ST_RDONLY`` on a read-only bind mount too, whose files are
    still written through the other mount, so the filesystem's superblock
    options decide. The mount is found by the open file's ``mnt_id``, since a
    device number does not match it on every filesystem (Btrfs subvolumes).
    False when it cannot be told."""
    try:
        fd = os.open(db, os.O_RDONLY)
        try:
            with open(f"{_FDINFO}/{fd}", encoding="ascii") as fh:
                mounts = [line.split()[1] for line in fh if line.startswith("mnt_id:")]
        finally:
            os.close(fd)
        with open(_MOUNTINFO, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                fields = line.split()
                if fields and fields[:1] == mounts:
                    return "ro" in fields[-1].split(",")  # superblock options come last
    except OSError:
        return False
    return False


@contextlib.contextmanager
def _read_transaction(db: Path) -> Iterator[sqlite3.Connection]:
    """One read transaction. ``immutable=1`` turns off locking and change
    detection, so it is only for a read-only filesystem and no ``-wal`` file
    (with one it would skip committed records), and never to get past another
    connection's lock."""
    try:
        conn = _connect(db, immutable=False)
    except sqlite3.OperationalError as exc:
        message = str(exc).lower()
        contended = "locked" in message or "busy" in message
        if contended or db.with_name(db.name + "-wal").exists() or not _on_read_only_filesystem(db):
            raise
        conn = _connect(db, immutable=True)
    try:
        yield conn
    finally:
        conn.close()


def read_leaves(root: str | os.PathLike) -> list[Leaf]:
    """Every leaf of ``root/ledger.db``, in order, from one read transaction."""
    path = Path(root) / DB_FILENAME
    if not path.is_file():
        raise LedgerDbError(f"{path} is not a file")
    try:
        with _read_transaction(Path(os.path.realpath(path))) as conn:
            return _leaves(conn, path)
    except sqlite3.Error as exc:
        raise LedgerDbError(f"{path}: cannot read: {exc}") from exc


def _leaves(conn: sqlite3.Connection, db: Path) -> list[Leaf]:
    version = conn.execute("SELECT value FROM emit_meta WHERE key='format_version'").fetchone()
    if version is None or version[0] != FORMAT_VERSION:
        found = "none" if version is None else repr(version[0])
        raise LedgerDbError(f"{db}: format_version {found} is not one this verifier reads ({FORMAT_VERSION!r})")

    bodies = dict(conn.execute("SELECT seq,line FROM emit_leaves"))
    entries = conn.execute("SELECT seq,value FROM cll_entries WHERE log_id=? ORDER BY seq", (LEDGER_ID,)).fetchall()

    leaves: list[Leaf] = []
    for expected, (seq, value) in enumerate(entries, start=1):
        if seq != expected or not isinstance(value, bytes) or len(value) != 32:
            raise LedgerDbError(f"{db}: the log's entries are not dense 32-byte leaves at seq {expected}")
        capsule_id = value.hex()
        if seq not in bodies:
            raise LedgerDbError(f"{db}: leaf seq {seq} ({capsule_id}) has no body: no emit_leaves row")
        line = bodies.pop(seq)
        if line is None:
            body, problem = _record_body(conn, db, seq, capsule_id)
        elif isinstance(line, bytes):
            body, problem = line, None
        else:
            body, problem = None, "emit_leaves.line is not bytes"
        if problem is None and b"\n" in body:
            problem = "the body is not one line"
        if problem is None:
            try:
                item = loads_bounded(
                    body.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_reject_constant
                )
            except ValueError:
                problem = "the body is not UTF-8 JSON with unique member names"
            else:
                if not isinstance(item, dict) or item.get("capsule_id") != capsule_id:
                    problem = f"the body's capsule_id is not the leaf's {capsule_id}"
                elif line is None and ("signature" in item or "key_id" in item):
                    # The envelope is stored beside the Capsule, never in it.
                    problem = f"the artifact record {capsule_id} has a signature or key_id member"
        leaves.append(Leaf(seq, problem=problem) if problem else Leaf(seq, item))
    if bodies:
        raise LedgerDbError(f"{db}: emit_leaves holds seq {min(bodies)}, which is no leaf of the log")
    return leaves


def _record_body(conn: sqlite3.Connection, db: Path, seq: int, capsule_id: str) -> tuple[bytes | None, str | None]:
    """The Capsule bytes of the leaf's artifact record, or why it is refused.
    A missing record is a missing leaf body, so it raises."""
    row = conn.execute(
        "SELECT capsule_bytes,producer_envelope,record_sha256 FROM capsule_store_capsules "
        "WHERE namespace=? AND capsule_id=?",
        (LEDGER_ID, capsule_id),
    ).fetchone()
    if row is None:
        raise LedgerDbError(f"{db}: leaf seq {seq} ({capsule_id}) has no body: no artifact record")
    capsule, envelope, checksum = row
    artifacts = conn.execute(
        "SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts "
        "WHERE namespace=? AND capsule_id=?",
        (LEDGER_ID, capsule_id),
    ).fetchall()
    if not isinstance(capsule, bytes) or not isinstance(envelope, bytes):
        return None, "the artifact record's capsule or envelope is not bytes"
    if not all(isinstance(v, str) for a in artifacts for v in (a[0], a[1], a[3], a[4])):
        return None, "the artifact record's inventory is not text"
    if storage_checksum(capsule_id, capsule, envelope, artifacts) != checksum:
        return None, f"the artifact record {capsule_id} does not match its storage checksum"
    # The storage checksum omits the content and reads purged as present, so
    # each artifact's state and content are checked on their own.
    for name, _, content, content_sha256, state in artifacts:
        if state == "present":
            ok = isinstance(content, bytes) and hashlib.sha256(content).hexdigest() == content_sha256
        elif state == "purged":
            ok = content is None and _HEX64.fullmatch(content_sha256) is not None
        else:
            ok = state == "never_retained" and content is None and content_sha256 == ""
        if not ok:
            return None, f"the artifact {name!r} of record {capsule_id} does not match its state and content_sha256"
    return capsule, None


def storage_checksum(capsule_id: str, capsule: bytes, envelope: bytes, artifacts: list) -> str:
    """The artifact store contract's storage checksum. ``artifacts`` are rows of
    (name, binding, content, content_sha256, state); content is not committed,
    and a purged artifact counts as present."""
    inventory = []
    for name, binding, _, content_sha256, state in sorted(artifacts, key=lambda a: a[0].encode("utf-8")):
        item = {"name": name}
        if binding:
            item["binding"] = binding
        item["state"] = "present" if state == "purged" else state
        if content_sha256:
            item["content_sha256"] = content_sha256
        inventory.append(item)
    text = json.dumps(
        {
            "capsule_id": capsule_id,
            "capsule": base64.b64encode(capsule).decode("ascii"),
            "producer_envelope": base64.b64encode(envelope).decode("ascii"),
            "artifacts": inventory,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
