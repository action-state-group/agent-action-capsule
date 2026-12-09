# SPDX-License-Identifier: BSD-3-Clause
"""``python/scripts/history_frame.py`` loads instance documents from a caller's directory.

The company repository's generators import this module over their own copy of ``spec/history-frame/``;
only the Basic level's two documents remain here.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "scripts"))

import history_frame  # noqa: E402

BASIC = "personal_history_basic/1"


def copy_basic(target: Path) -> None:
    for name in history_frame.FILES[BASIC]:
        shutil.copy(history_frame.DOCS / name, target / name)


def test_every_instance_stays_listed() -> None:
    assert set(history_frame.FILES) == set(history_frame.DIGESTS) == {
        BASIC,
        "personal_history_outcome/1",
        *(f"standard_history/{n}" for n in range(1, 6)),
        *(f"inference-service-history/{n}" for n in range(3)),
    }


@pytest.mark.parametrize("how", ["argument", "environment"])
def test_documents_come_from_the_given_directory(how: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    copy_basic(tmp_path)
    monkeypatch.setattr(history_frame, "DOCS", tmp_path / "absent")
    if how == "argument":
        history_frame.load(BASIC, tmp_path)
    else:
        monkeypatch.setenv("HISTORY_FRAME_DOCS", str(tmp_path))
        history_frame.load(BASIC)


def test_a_document_the_directory_lacks_is_read_from_this_repository(tmp_path: Path) -> None:
    history_frame.load(BASIC, tmp_path)


def test_a_wrong_document_in_the_given_directory_is_refused(tmp_path: Path) -> None:
    copy_basic(tmp_path)
    table = tmp_path / history_frame.FILES[BASIC][0]
    table.write_text(table.read_text(encoding="utf-8").replace("{", '{"extra": "x",', 1), encoding="utf-8")
    with pytest.raises(AssertionError):
        history_frame.load(BASIC, tmp_path)
