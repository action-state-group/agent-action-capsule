# SPDX-License-Identifier: BSD-3-Clause
"""A Capsule's JSON text that repeats an object member name is refused, at any
depth, by every reader that takes Capsule bytes (vectors/cross-language/
duplicate-member-names.json; the same cases run in Go, TypeScript and Rust)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_action_capsule.canonical import DuplicateNameError, loads_bounded, loads_capsule
from agent_action_capsule.cli import main

CASES = json.loads(
    (Path(__file__).resolve().parents[2] / "vectors/cross-language/duplicate-member-names.json").read_text("utf-8")
)["cases"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_the_shared_cases(case):
    if case["accept"]:
        assert loads_capsule(case["json"]) == json.loads(case["json"])
        assert loads_capsule(case["json"].encode()) == json.loads(case["json"])
    else:
        with pytest.raises(DuplicateNameError):
            loads_capsule(case["json"])


def test_the_limits_of_the_bounded_reader_still_hold():
    for text in ("[" * 129 + "]" * 129, "\ufeff{}"):
        with pytest.raises(ValueError) as bounded:
            loads_bounded(text)
        with pytest.raises(type(bounded.value)):
            loads_capsule(text)


def _refused():
    return next(c["json"] for c in CASES if not c["accept"])


def test_verify_cannot_read_such_a_file(tmp_path, capsys):
    path = tmp_path / "capsule.json"
    path.write_text(_refused(), encoding="utf-8")
    assert main(["verify", str(path)]) == 2
    assert "more than once" in capsys.readouterr().err


@pytest.mark.parametrize("name,lines", [("book.jsonl", 1), ("book.jsonl", 2), ("store.json", 1)])
def test_a_store_that_holds_one_is_not_clean(tmp_path, capsys, name, lines):
    path = tmp_path / name
    path.write_text((_refused() + "\n") * lines, encoding="utf-8")
    assert main(["verify", "--store", str(path)]) != 0
    out = capsys.readouterr()
    assert "more than once" in out.out + out.err


def test_a_document_written_over_several_lines_is_not_read_line_by_line(tmp_path, capsys):
    path = tmp_path / "store.json"
    path.write_text('[\n{"operator":"A",\n"operator":"B"}\n,\n{"operator":"A"}\n]\n', encoding="utf-8")
    assert main(["verify", "--store", str(path)]) == 2
    assert "more than once" in capsys.readouterr().err
