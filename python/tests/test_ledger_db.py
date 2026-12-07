# SPDX-License-Identifier: BSD-3-Clause
"""``verify --store`` over a ``ledger.db`` ledger directory. The fixture is
built here from the documented layout (capsule-emit ``docs/ledger-db.md``, the
artifact store contract and CLL's relational schema); no capsule-emit."""
import hashlib
import json
import os
import sqlite3
from pathlib import Path

import pytest
from test_cli_store_inputs import BACKFILL, DISCLOSURE, PADDING, STAMP, _capsule, _ledger_store, _line

from agent_action_capsule import ledger_db
from agent_action_capsule.cli import main
from agent_action_capsule.ledger_db import storage_checksum

SCHEMA = """
CREATE TABLE cll_entries (log_id TEXT NOT NULL, seq INTEGER NOT NULL, value BLOB NOT NULL,
  appended_at TEXT NOT NULL, PRIMARY KEY(log_id, seq), UNIQUE(log_id, value));
CREATE TABLE capsule_store_capsules (namespace TEXT NOT NULL, capsule_id TEXT NOT NULL,
  capsule_bytes BLOB NOT NULL, producer_envelope BLOB NOT NULL, record_sha256 TEXT NOT NULL,
  PRIMARY KEY (namespace, capsule_id));
CREATE TABLE capsule_store_artifacts (namespace TEXT NOT NULL, capsule_id TEXT NOT NULL, name TEXT NOT NULL,
  digest_field TEXT NOT NULL, content_bytes BLOB NULL, content_sha256 TEXT NOT NULL,
  retention_state TEXT NOT NULL, PRIMARY KEY (namespace, capsule_id, name));
CREATE TABLE emit_leaves (seq INTEGER PRIMARY KEY, consequential INTEGER NOT NULL CHECK (consequential IN (0, 1)),
  line BLOB NULL);
CREATE TABLE emit_keys (public_key BLOB PRIMARY KEY CHECK (length(public_key) = 32));
CREATE TABLE emit_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO emit_meta(key, value) VALUES ('format_version', '1');
"""

ENVELOPE = b"envelope bytes, not verified here"


def _artifact_rows(content: bytes = b'{"n":1}') -> list:
    return [("payload", "", content, hashlib.sha256(content).hexdigest(), "present")]


def _ledger_db(root: Path, entries: list) -> Path:
    """``root/ledger.db`` in WAL mode. Each entry is ``(obj, in_store)``: a
    stored record keeps the Capsule bytes, any other keeps its ledger line."""
    root.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(root / "ledger.db")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    for seq, (obj, in_store) in enumerate(entries, start=1):
        capsule_id, body = obj["capsule_id"], _line(obj).rstrip(b"\n")
        conn.execute("INSERT INTO cll_entries VALUES ('ledger', ?, ?, '')", (seq, bytes.fromhex(capsule_id)))
        conn.execute("INSERT INTO emit_leaves VALUES (?, 1, ?)", (seq, None if in_store else body))
        if in_store:
            rows = _artifact_rows()
            checksum = storage_checksum(capsule_id, body, ENVELOPE, rows)
            conn.execute(
                "INSERT INTO capsule_store_capsules VALUES ('ledger', ?, ?, ?, ?)",
                (capsule_id, body, ENVELOPE, checksum),
            )
            for name, binding, content, sha, state in rows:
                conn.execute(
                    "INSERT INTO capsule_store_artifacts VALUES ('ledger', ?, ?, ?, ?, ?, ?)",
                    (capsule_id, name, binding, content, sha, state),
                )
    conn.commit()
    conn.close()
    return root


def _sql(root: Path, statement: str, *args) -> None:
    conn = sqlite3.connect(root / "ledger.db")
    conn.execute(statement, args)
    conn.commit()
    conn.close()


def _entries() -> list:
    padding = PADDING["pos-padding-a"]["record"]
    return [
        (_capsule(), True),
        (_capsule("pos-blocked"), False),
        (padding, True),
        (STAMP, False),
        (DISCLOSURE, False),
        (BACKFILL, False),
    ]


def _build(kind: str, root: Path) -> Path:
    if kind == "ledger_db":
        return _ledger_db(root, _entries())
    return _ledger_store(root, [b"".join(_line(obj) for obj, _ in _entries())])


@pytest.mark.parametrize("kind", ["ledger_store", "ledger_db"])
def test_same_verification_over_both_ledger_forms(tmp_path, capsys, kind):
    assert main(["verify", "--store", str(_build(kind, tmp_path / "l"))]) == 0
    out = capsys.readouterr().out
    assert "Store-level verification of 2 capsule(s)" in out
    assert "3 bookkeeping entries not checked (1 checkpoint stamp, 1 witness backfill, 1 disclosure record)" in out
    assert "1 padding record checked" in out


@pytest.mark.parametrize("kind", ["ledger_store", "ledger_db"])
def test_focus_capsule_against_both_ledger_forms(tmp_path, capsys, kind):
    capsule = tmp_path / "c.json"
    capsule.write_text(json.dumps(_capsule()))
    assert main(["verify", "--store", str(_build(kind, tmp_path / "l")), str(capsule), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


@pytest.mark.parametrize("in_store", [True, False])
def test_a_tampered_capsule_is_not_ok(tmp_path, in_store):
    capsule = _capsule() | {"operator": "someone else"}
    assert main(["verify", "--store", str(_ledger_db(tmp_path / "l", [(capsule, in_store)]))]) == 1


def test_ledger_db_wins_over_an_old_manifest(tmp_path, capsys):
    root = _ledger_store(tmp_path / "l", [_line(_capsule()) + _line(_capsule("pos-blocked"))])
    _ledger_db(root, [(_capsule(), True)])
    assert main(["verify", "--store", str(root)]) == 0
    assert "Store-level verification of 1 capsule(s)" in capsys.readouterr().out


@pytest.mark.parametrize("broken", [b"", b"not sqlite" * 100, None])
def test_an_unreadable_ledger_db_never_falls_back_to_the_segments(tmp_path, capsys, broken):
    root = _ledger_store(tmp_path / "l", [_line(_capsule())])
    if broken is None:
        (root / "ledger.db").symlink_to(tmp_path / "absent")
    else:
        (root / "ledger.db").write_bytes(broken)
    assert main(["verify", "--store", str(root)]) == 2
    captured = capsys.readouterr()
    assert "cannot read store" in captured.err and "Store-level" not in captured.out


@pytest.mark.parametrize(
    ("statements", "message"),
    [
        (["DELETE FROM emit_leaves WHERE seq=2"], "has no body: no emit_leaves row"),
        (["DELETE FROM capsule_store_capsules"], "has no body: no artifact record"),
        (["DELETE FROM cll_entries WHERE seq=2", "DELETE FROM emit_leaves WHERE seq=2"], "not dense"),
        (["DELETE FROM cll_entries WHERE seq=6"], "which is no leaf of the log"),
        (["UPDATE emit_meta SET value='2'"], "format_version '2'"),
        (["DELETE FROM emit_meta"], "format_version none"),
        (["DROP TABLE emit_meta"], "no such table"),
    ],
)
def test_a_broken_ledger_db_is_an_error_not_verified(tmp_path, capsys, statements, message):
    root = _ledger_db(tmp_path / "l", _entries())
    for statement in statements:
        _sql(root, statement)
    assert main(["verify", "--store", str(root)]) == 2
    captured = capsys.readouterr()
    assert message in captured.err and "Store-level" not in captured.out


_NAN_STAMP = _line(STAMP | {"capsule_id": _capsule()["capsule_id"], "checkpoint": float("nan")})[:-1]
_DUPLICATE_ID = b'{"capsule_id":"' + b"0" * 64 + b'",' + _line(_capsule())[1:-1]


@pytest.mark.parametrize(
    ("in_store", "statement", "args", "message"),
    [
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (_line(_capsule("pos-blocked"))[:-1],), "capsule_id is not"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (b"[1]",), "capsule_id is not"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (b"{",), "not UTF-8 JSON"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (_line(_capsule())[:-1].decode().encode("utf-16"),), "not UTF-8 JSON"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (_DUPLICATE_ID,), "unique member names"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (b"[" * 5000,), "not UTF-8 JSON"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (_line(_capsule())[:-2] + b"\n}",), "not one line"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (b"[" * 200 + b"]" * 200,), "not UTF-8 JSON"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", (_NAN_STAMP,), "not UTF-8 JSON"),
        (False, "UPDATE emit_leaves SET line=? WHERE seq=1", ("text",), "not bytes"),
        (True, "UPDATE capsule_store_capsules SET record_sha256=?", ("0" * 64,), "storage checksum"),
        (True, "UPDATE capsule_store_capsules SET producer_envelope=?", (b"x",), "storage checksum"),
        (True, "UPDATE capsule_store_artifacts SET content_bytes=?", (b"x",), "content_sha256"),
        (True, "UPDATE capsule_store_artifacts SET content_bytes=?", ('{"n":1}',), "content_sha256"),
        (True, "UPDATE capsule_store_artifacts SET retention_state=?", ("purged",), "state and content"),
        (True, "UPDATE capsule_store_capsules SET capsule_bytes=?", ("text",), "not bytes"),
    ],
)
def test_a_record_that_does_not_bind_is_refused(tmp_path, capsys, in_store, statement, args, message):
    root = _ledger_db(tmp_path / "l", [(_capsule(), in_store), (_capsule("pos-blocked"), False)])
    _sql(root, statement, *args)
    assert main(["verify", "--store", str(root)]) == 1
    out = capsys.readouterr().out
    assert "problem: ledger.db seq 1:" in out and message in out
    assert "Store-level verification of 1 capsule(s)" in out
    assert main(["verify", "--store", str(root), "--json"]) == 1
    captured = capsys.readouterr()
    assert len(json.loads(captured.out)) == 1 and message in captured.err


def test_a_stored_record_whose_body_names_another_capsule_is_refused(tmp_path, capsys):
    """The checksum matches, so only the leaf comparison can refuse it."""
    root = _ledger_db(tmp_path / "l", [(_capsule(), True)])
    body = _line(_capsule("pos-blocked"))[:-1]
    checksum = storage_checksum(_capsule()["capsule_id"], body, ENVELOPE, _artifact_rows())
    _sql(root, "UPDATE capsule_store_capsules SET capsule_bytes=?, record_sha256=?", body, checksum)
    assert main(["verify", "--store", str(root)]) == 1
    assert "capsule_id is not the leaf's" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("body", "rows", "message"),
    [
        (_line(_capsule())[:-2] + b"\n}", _artifact_rows(), "not one line"),
        (_line(_capsule() | {"signature": "00"})[:-1], _artifact_rows(), "signature or key_id member"),
        (_line(_capsule() | {"key_id": "11" * 32})[:-1], _artifact_rows(), "signature or key_id member"),
        (_line(_capsule())[:-1], [("payload", "", None, "g" * 64, "purged")], "state and content"),
        (_line(_capsule())[:-1], [("payload", "", None, "0" * 64, "never_retained")], "state and content"),
        (_line(_capsule())[:-1], [("payload", "", None, "", "other")], "state and content"),
    ],
)
def test_a_stored_record_with_a_matching_checksum_is_still_checked(tmp_path, capsys, body, rows, message):
    root = _ledger_db(tmp_path / "l", [(_capsule(), True)])
    name, binding, content, sha, state = rows[0]
    checksum = storage_checksum(_capsule()["capsule_id"], body, ENVELOPE, rows)
    _sql(root, "UPDATE capsule_store_capsules SET capsule_bytes=?, record_sha256=?", body, checksum)
    _sql(
        root,
        "UPDATE capsule_store_artifacts SET content_bytes=?, content_sha256=?, retention_state=?",
        content, sha, state,
    )
    assert main(["verify", "--store", str(root)]) == 1
    assert message in capsys.readouterr().out


@pytest.mark.parametrize("error", ["database is locked", "database is busy"])
def test_contention_on_read_only_media_is_not_opened_immutable(tmp_path, monkeypatch, error):
    root = _ledger_db(tmp_path / "l", [(_capsule(), False)])
    asked = []

    def connect(db, *, immutable):
        asked.append(immutable)
        raise sqlite3.OperationalError(error)

    monkeypatch.setattr(ledger_db, "_connect", connect)
    monkeypatch.setattr(ledger_db, "_on_read_only_filesystem", lambda db: True)
    assert main(["verify", "--store", str(root)]) == 2
    assert asked == [False]


def test_a_purged_original_keeps_the_checksum(tmp_path):
    root = _ledger_db(tmp_path / "l", [(_capsule(), True)])
    _sql(root, "UPDATE capsule_store_artifacts SET content_bytes=NULL, retention_state='purged'")
    assert main(["verify", "--store", str(root)]) == 0


def test_the_ledger_db_is_not_written(tmp_path):
    root = _ledger_db(tmp_path / "l", _entries())
    before = (root / "ledger.db").read_bytes()
    assert main(["verify", "--store", str(root)]) == 0
    assert (root / "ledger.db").read_bytes() == before


@pytest.mark.parametrize(("read_only_filesystem", "code", "opened"), [(True, 0, [False, True]), (False, 2, [False])])
def test_immutable_is_only_for_a_read_only_filesystem(tmp_path, monkeypatch, read_only_filesystem, code, opened):
    root = _ledger_db(tmp_path / "l", [(_capsule(), False)])
    real, asked = ledger_db._connect, []

    def connect(db, *, immutable):
        asked.append(immutable)
        if not immutable:
            raise sqlite3.OperationalError("unable to open database file")
        return real(db, immutable=immutable)

    monkeypatch.setattr(ledger_db, "_connect", connect)
    monkeypatch.setattr(ledger_db, "_on_read_only_filesystem", lambda db: read_only_filesystem)
    assert main(["verify", "--store", str(root)]) == code
    assert asked == opened


@pytest.mark.skipif(not hasattr(os, "statvfs"), reason="no statvfs")
def test_the_read_only_check_asks_the_file_not_its_directory(tmp_path, monkeypatch):
    asked = []
    real = os.statvfs
    monkeypatch.setattr(os, "statvfs", lambda path: asked.append(path) or real(path))
    db = _ledger_db(tmp_path / "l", [(_capsule(), False)]) / "ledger.db"
    assert ledger_db._on_read_only_filesystem(db) is False
    assert asked == [db]


@pytest.mark.parametrize(("superblock", "expected"), [("ro,errors=continue", True), ("rw", False), (None, False)])
def test_a_read_only_bind_mount_is_not_a_read_only_filesystem(tmp_path, monkeypatch, superblock, expected):
    """The mount is read-only in each case; the superblock decides. Its device
    number differs from the file's, as on a Btrfs subvolume."""

    (tmp_path / "db").write_bytes(b"")
    (tmp_path / "fdinfo").mkdir()
    real_open = os.open

    def open_with_fdinfo(path, flags):
        fd = real_open(path, flags)
        (tmp_path / "fdinfo" / str(fd)).write_text("pos:\t0\nmnt_id:\t36\n")
        return fd

    monkeypatch.setattr(os, "open", open_with_fdinfo)
    mountinfo = tmp_path / "mountinfo"
    if superblock:
        mountinfo.write_text(
            "35 1 0:1 / / rw - ext4 /dev/r ro\n"
            f"36 35 0:99 / /mnt ro,noatime - btrfs /dev/x {superblock}\n"
        )
    monkeypatch.setattr(ledger_db, "_FDINFO", str(tmp_path / "fdinfo"))
    monkeypatch.setattr(ledger_db, "_MOUNTINFO", str(mountinfo))
    assert ledger_db._superblock_read_only(tmp_path / "db") is expected



def test_a_present_empty_original_is_accepted(tmp_path):
    root = _ledger_db(tmp_path / "l", [(_capsule(), True)])
    rows = _artifact_rows(b"")
    checksum = storage_checksum(_capsule()["capsule_id"], _line(_capsule())[:-1], ENVELOPE, rows)
    _sql(root, "UPDATE capsule_store_artifacts SET content_bytes=?, content_sha256=?", b"", rows[0][3])
    _sql(root, "UPDATE capsule_store_capsules SET record_sha256=?", checksum)
    assert main(["verify", "--store", str(root)]) == 0


def test_records_still_in_the_wal_are_read(tmp_path, capsys):
    root = _ledger_db(tmp_path / "l", [(_capsule(), False)])
    capsule = _capsule("pos-blocked")
    writer = sqlite3.connect(root / "ledger.db")
    writer.execute(
        "INSERT INTO cll_entries VALUES ('ledger', 2, ?, '')", (bytes.fromhex(capsule["capsule_id"]),)
    )
    writer.execute("INSERT INTO emit_leaves VALUES (2, 1, ?)", (_line(capsule)[:-1],))
    writer.commit()
    try:
        assert (root / "ledger.db-wal").stat().st_size > 0
        assert main(["verify", "--store", str(root)]) == 0
    finally:
        writer.close()
    assert "Store-level verification of 2 capsule(s)" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("artifacts", "golden"),
    [
        (
            [
                ("payload", "model_attestation.compute_attestation.agent_input_digest", b"{}\n", "present"),
                ("agent_output", "model_attestation.compute_attestation.agent_output_digest", None, "never_retained"),
            ],
            "ac78a7aa2b9206e55c1932931afa35f3f5bee9ec836724e925c8e5256cf1ddb9",
        ),
        ([], "33be5d36fbe3fcd89e5ec0a3ac5feb0ea764fa08053c34d0978c99fc2dfb71f4"),
    ],
)
def test_storage_checksum_goldens(artifacts, golden):
    """The artifact store contract's goldens, over the synthetic record of its
    conformance vectors."""
    rows = [(n, b, c, hashlib.sha256(c).hexdigest() if c is not None else "", s) for n, b, c, s in artifacts]
    assert storage_checksum("aa" * 32, b"{}", bytes([0, 1, 2, 255]), rows) == golden
