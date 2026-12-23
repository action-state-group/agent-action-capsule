# SPDX-License-Identifier: BSD-3-Clause
"""schemas/generate_result_examples.py runs and reproduces every committed
Evidence Result fixture byte for byte (#1104)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors" / "evidence-result"
GENERATOR = ROOT / "schemas" / "generate_result_examples.py"


def test_generator_reproduces_every_fixture(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "path", [*sys.path])
    spec = importlib.util.spec_from_file_location("generate_result_examples", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # The generator prints each path relative to the repository root.
    monkeypatch.setattr(module, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(module, "OUT_DIR", tmp_path)
    assert module.main() == 0

    def files(root: Path) -> dict[str, bytes]:
        return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*.json")}

    assert files(tmp_path) == files(VECTORS)
