# SPDX-License-Identifier: BSD-3-Clause
"""``verify --store`` over a ledger read by an installed ledger loader. The
loader here is in-test: agent-action-capsule reads no ledger tables."""
import json
import sys
from pathlib import Path

import pytest
from test_cli_store_inputs import BACKFILL, DISCLOSURE, PADDING, STAMP, _capsule, _ledger_store, _line

from agent_action_capsule import cli
from agent_action_capsule.canonical import json_digest
from agent_action_capsule.cli import main


def _position(number: int, obj: dict, record_class: str) -> dict:
    return {"position": number, "id": obj["capsule_id"], "class": record_class, "line": _line(obj)[:-1]}


def _entries() -> list:
    return [
        (_capsule() | {"signature": "00", "key_id": "11" * 32}, "capsule"),
        (_capsule("pos-blocked"), "unsigned_capsule"),
        (PADDING["pos-padding-a"]["record"], "capsule"),
        (STAMP, "entry"),
        (DISCLOSURE, "entry"),
        (BACKFILL, "entry"),
    ]


def _records() -> list:
    return [_position(n, obj, cls) for n, (obj, cls) in enumerate(_entries(), start=1)]


class _EntryPoint:
    def __init__(self, loader, value="provider:load"):
        self.value, self._loader = value, loader

    def load(self):
        return self._loader


def _install(monkeypatch, *loaders) -> None:
    monkeypatch.setattr(cli, "_ledger_loaders", lambda: list(loaders))


def _ledger(root: Path) -> Path:
    """A directory holding ledger.db; only the loader gives it meaning."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "ledger.db").write_bytes(b"not opened by this package")
    return root


def _serve(monkeypatch, records: list) -> list:
    asked = []
    _install(monkeypatch, _EntryPoint(lambda directory: asked.append(directory) or iter(records)))
    return asked


def _build(kind: str, monkeypatch, root: Path) -> Path:
    if kind == "loader":
        _serve(monkeypatch, _records())
        return _ledger(root)
    return _ledger_store(root, [b"".join(_line(obj) for obj, _ in _entries())])


@pytest.mark.parametrize("kind", ["ledger_store", "loader"])
def test_same_verification_over_both_ledger_forms(tmp_path, capsys, monkeypatch, kind):
    assert main(["verify", "--store", str(_build(kind, monkeypatch, tmp_path / "l"))]) == 0
    out = capsys.readouterr().out
    apart = kind == "loader"  # only a loader says what class a record is
    assert f"Store-level verification of {1 if apart else 2} capsule(s)" in out
    assert ("4 record(s) not held as capsule, none verified evidence (3 entry, 1 unsigned_capsule)" in out) is apart
    assert ("[1, unsigned_capsule, not verified evidence] checks_ok: True" in out) is apart
    assert "3 bookkeeping entries not checked (1 checkpoint stamp, 1 witness backfill, 1 disclosure record)" in out
    assert "1 padding record checked" in out


@pytest.mark.parametrize("kind", ["ledger_store", "loader"])
def test_focus_capsule_against_both_ledger_forms(tmp_path, capsys, monkeypatch, kind):
    capsule = tmp_path / "c.json"
    capsule.write_text(json.dumps(_capsule()))
    assert main(["verify", "--store", str(_build(kind, monkeypatch, tmp_path / "l")), str(capsule), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_the_loader_gets_the_directory_and_old_segments_are_not_read(tmp_path, capsys, monkeypatch):
    root = _ledger(_ledger_store(tmp_path / "l", [_line(_capsule()) + _line(_capsule("pos-blocked"))]))
    asked = _serve(monkeypatch, _records()[:1])
    assert main(["verify", "--store", str(root)]) == 0
    assert asked == [str(root)]
    assert "Store-level verification of 1 capsule(s)" in capsys.readouterr().out


def test_a_tampered_capsule_is_not_ok(tmp_path, monkeypatch):
    _serve(monkeypatch, [_position(1, _capsule() | {"operator": "someone else"}, "capsule")])
    assert main(["verify", "--store", str(_ledger(tmp_path / "l"))]) == 1


def _bad(line: bytes) -> dict:
    return {"position": 1, "id": _capsule()["capsule_id"], "class": "entry", "line": line}


_TEXT = _line(_capsule())[:-1]


@pytest.mark.parametrize(
    ("record", "message"),
    [
        ({"position": 1, "id": "cc" * 32, "refusal": "record is corrupt"}, "position 1: record is corrupt"),
        (_bad(_line(_capsule("pos-blocked"))[:-1]), "capsule_id is not the position's"),
        (_bad(b"[1]"), "capsule_id is not the position's"),
        (_bad(b"{"), "cannot be read as a record"),
        (_bad(b"\xff"), "codec can't decode"),
        (_bad(_TEXT + b"\n"), "more than one line"),
        (_bad(b'{"capsule_id":"' + b"0" * 64 + b'",' + _TEXT[1:]), "duplicate member"),
        (_bad(b'{"x":NaN,' + _TEXT[1:]), "NaN is not JSON"),
        (_bad(b'{"x":1e400,' + _TEXT[1:]), "1e400 is out of range"),
        (_bad(b"[" * 200 + b"]" * 200), "nested more than"),
    ],
)
def test_one_bad_position_is_refused_and_the_rest_verified(tmp_path, capsys, monkeypatch, record, message):
    _serve(monkeypatch, [record, _position(2, _capsule("pos-blocked"), "unsigned_capsule")])
    root = str(_ledger(tmp_path / "l"))
    assert main(["verify", "--store", root]) == 1
    out = capsys.readouterr().out
    assert "problem: position 1:" in out and message in out
    assert "Store-level verification of 0 capsule(s)" in out and "[0, unsigned_capsule" in out
    _serve(monkeypatch, [record, _position(2, _capsule("pos-blocked"), "unsigned_capsule")])
    assert main(["verify", "--store", root, "--json"]) == 1
    captured = capsys.readouterr()
    assert len(json.loads(captured.out)) == 1 and message in captured.err


def _raises_midway(directory):
    yield _records()[0]
    raise OSError("connection lost")


def _raises_at_once(directory):
    raise RuntimeError("cannot open")


def _good() -> dict:
    return _records()[0]


@pytest.mark.parametrize(
    ("loader", "message"),
    [
        (_raises_midway, "OSError: connection lost"),
        (_raises_at_once, "RuntimeError: cannot open"),
        (lambda d: None, "TypeError"),
        (lambda d: [_good(), _good()], "position 2: not a mapping for that position"),
        (lambda d: [_good() | {"position": True}], "not a mapping for that position"),
        (lambda d: [b"line"], "not a mapping for that position"),
        (lambda d: [_good() | {"id": "AA" * 32}], "id is not 64 lowercase hex"),
        (lambda d: [_good() | {"class": "other"}], "needs a known class"),
        (lambda d: [_good() | {"line": "text"}], "the line as bytes"),
        (lambda d: [_good() | {"refusal": "both"}], "a refusal is text and has no class or line"),
        (lambda d: [_good(), {"position": 2, "id": "cc" * 32, "class": "entry", "refusal": "x"}], "has no class or line"),
    ],
)
def test_a_ledger_the_loader_cannot_give_whole_verifies_nothing(tmp_path, capsys, monkeypatch, loader, message):
    _install(monkeypatch, _EntryPoint(loader))
    assert main(["verify", "--store", str(_ledger(tmp_path / "l"))]) == 2
    captured = capsys.readouterr()
    assert message in captured.err and captured.out == ""


@pytest.mark.parametrize(
    "loaders", [[], [_EntryPoint(None, "a:load"), _EntryPoint(None, "b:load")]], ids=["none", "two"]
)
def test_exactly_one_loader_is_needed_and_segments_are_never_a_fallback(tmp_path, capsys, monkeypatch, loaders):
    root = _ledger(_ledger_store(tmp_path / "l", [_line(_capsule())]))
    _install(monkeypatch, *loaders)
    assert main(["verify", "--store", str(root)]) == 2
    captured = capsys.readouterr()
    assert "needs exactly one installed ledger loader" in captured.err and captured.out == ""


def _dist(site: Path, name: str) -> None:
    info = site / f"{name}-1.0.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
    (info / "entry_points.txt").write_text(f"[{cli.LEDGER_LOADER_GROUP}]\nledger = aac_test_provider:load\n")


def test_two_distributions_naming_one_target_are_two_loaders(tmp_path, capsys, monkeypatch):
    for name in ("provider", "other_provider"):
        _dist(tmp_path / "site", name)
    monkeypatch.syspath_prepend(str(tmp_path / "site"))
    assert main(["verify", "--store", str(_ledger(tmp_path / "l"))]) == 2
    captured = capsys.readouterr()
    assert "needs exactly one installed ledger loader" in captured.err and captured.out == ""


def test_an_installed_entry_point_is_found_and_run(tmp_path, capsys, monkeypatch):
    """Through the real importlib.metadata lookup, from a dist-info on sys.path.
    A second copy of the same distribution further down the path is not a second loader."""
    site = tmp_path / "site"
    _dist(site, "provider")
    _dist(tmp_path / "shadowed", "provider")
    monkeypatch.syspath_prepend(str(tmp_path / "shadowed"))
    record = _position(1, _capsule(), "capsule")
    (site / "aac_test_provider.py").write_text(f"def load(directory):\n    return [{record!r}]\n")
    monkeypatch.syspath_prepend(str(site))
    assert main(["verify", "--store", str(_ledger(tmp_path / "l"))]) == 0
    assert "Store-level verification of 1 capsule(s)" in capsys.readouterr().out


@pytest.mark.parametrize(
    "entry_points_text",
    [b"[other]\nno delimiter\n", b"[other]\n\xff = x:y\n"],
    ids=["unparsable", "not utf-8"],
)
@pytest.mark.parametrize("with_provider", [True, False])
def test_a_package_with_broken_metadata_is_passed_over(tmp_path, capsys, monkeypatch, entry_points_text, with_provider):
    site = tmp_path / "site"
    broken = site / "broken-1.0.dist-info"
    broken.mkdir(parents=True)
    (broken / "METADATA").write_text("Metadata-Version: 2.1\nName: broken\nVersion: 1.0\n")
    (broken / "entry_points.txt").write_bytes(entry_points_text)
    if with_provider:
        _dist(site, "provider")
        record = _position(1, _capsule(), "capsule")
        (site / "aac_test_provider.py").write_text(f"def load(directory):\n    return [{record!r}]\n")
    monkeypatch.syspath_prepend(str(site))
    monkeypatch.delitem(sys.modules, "aac_test_provider", raising=False)
    assert main(["verify", "--store", str(_ledger(tmp_path / "l"))]) == (0 if with_provider else 2)
    assert ("installed: none" in capsys.readouterr().err) is not with_provider


@pytest.mark.parametrize(
    ("classes", "marked"),
    [(["entry"], "entry"), (["unsigned_capsule"], "unsigned_capsule"), (["capsule"], None), (["entry", "capsule"], None)],
)
def test_a_record_not_held_as_a_signed_capsule_is_never_shown_as_verified(tmp_path, capsys, monkeypatch, classes, marked):
    records = [_position(n, _capsule(), c) for n, c in enumerate(classes, start=1)]
    root = str(_ledger(tmp_path / "l"))
    capsule = tmp_path / "c.json"
    capsule.write_text(json.dumps(_capsule()))
    _serve(monkeypatch, records)
    assert main(["verify", "--store", root, str(capsule), "--json"]) == 0
    one = json.loads(capsys.readouterr().out)
    assert one.get("record_class") == marked and ("ok" in one) is not bool(marked)
    _serve(monkeypatch, records)
    assert main(["verify", "--store", root, str(capsule)]) == 0
    assert ("not verified evidence: " in capsys.readouterr().out) is bool(marked)
    _serve(monkeypatch, records)
    assert main(["verify", "--store", root, "--json"]) == 0
    results = json.loads(capsys.readouterr().out)
    assert [r.get("record_class") for r in results] == [None if c == "capsule" else c for c in classes]
    assert sum(r.get("ok", False) for r in results) == classes.count("capsule")


def test_a_signed_duplicate_of_an_unsigned_record_adds_no_evidence(tmp_path, capsys, monkeypatch):
    parent = _capsule()
    child = _capsule("pos-blocked") | {"chain": {"parent_capsule_id": parent["capsule_id"], "relation": "duplicates"}}
    child["capsule_id"] = json_digest({k: v for k, v in child.items() if k != "capsule_id"})
    records = [_position(1, parent, "unsigned_capsule"), _position(2, child, "capsule")]
    root = str(_ledger(tmp_path / "l"))
    _serve(monkeypatch, records)
    main(["verify", "--store", root, "--json"])
    results = json.loads(capsys.readouterr().out)
    assert [("ok" in r) for r in results] == [False, False]
    assert results[1]["not_verified_evidence"] == "duplicate of an unsigned_capsule"
    assert "count this pair once" not in json.dumps(results) and "adds no verified evidence" in json.dumps(results[1])
    capsule = tmp_path / "child.json"
    capsule.write_text(json.dumps(child))
    _serve(monkeypatch, records)
    main(["verify", "--store", root, str(capsule), "--json"])
    one = json.loads(capsys.readouterr().out)
    assert "ok" not in one and one["not_verified_evidence"] == "duplicate of an unsigned_capsule"
    _serve(monkeypatch, records)
    main(["verify", "--store", root])
    assert "Store-level verification of 0 capsule(s)" in capsys.readouterr().out


@pytest.mark.parametrize("child_class", ["unsigned_capsule", "entry"])
def test_an_apart_duplicate_of_an_apart_record_gets_no_count_it_hint(tmp_path, capsys, monkeypatch, child_class):
    parent = _capsule()
    child = _capsule("pos-blocked") | {"chain": {"parent_capsule_id": parent["capsule_id"], "relation": "duplicates"}}
    child["capsule_id"] = json_digest({k: v for k, v in child.items() if k != "capsule_id"})
    _serve(monkeypatch, [_position(1, parent, "unsigned_capsule"), _position(2, child, child_class)])
    main(["verify", "--store", str(_ledger(tmp_path / "l")), "--json"])
    results = json.loads(capsys.readouterr().out)
    assert results[1]["record_class"] == results[1]["not_verified_evidence"] == child_class
    assert "count this pair once" not in json.dumps(results) and "adds no verified evidence" in json.dumps(results[1])
