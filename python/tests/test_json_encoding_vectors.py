# SPDX-License-Identifier: BSD-3-Clause
"""The shared JSON text encoding against ``vectors/json-encoding`` (#1043).

A JSON text is UTF-8 with no byte order mark. ``loads_bounded`` and the Bundle
fragment reader refuse a leading EF BB BF, UTF-16, UTF-32 and invalid UTF-8,
and read the accepted cases as the value in the file. Go, TypeScript and Rust
run the same file.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import base_executed

from agent_action_capsule.bundle import decode_fragment
from agent_action_capsule.canonical import jcs, loads_bounded
from agent_action_capsule.verify import verify

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "vectors" / "json-encoding"
CASES = json.loads((DIR / "cases.json").read_text(encoding="utf-8"))["cases"]
ACCEPTED = [c for c in CASES if c["accept"]]
REFUSED = [c for c in CASES if not c["accept"]]


def test_generator_reproduces_every_file_byte_for_byte(tmp_path):
    (tmp_path / "README.md").write_bytes((DIR / "README.md").read_bytes())
    script = ROOT / "python" / "scripts" / "generate_json_encoding_vectors.py"
    subprocess.run([sys.executable, str(script), "--out", str(tmp_path)], check=True)
    for path in DIR.iterdir():
        assert (tmp_path / path.name).read_bytes() == path.read_bytes(), path.name


def test_the_readme_lists_every_case():
    readme = (DIR / "README.md").read_text(encoding="utf-8")
    for case in CASES:
        assert f"`{case['id']}`" in readme, case["id"]


@pytest.mark.parametrize("case", ACCEPTED, ids=lambda c: c["id"])
def test_an_accepted_text_reads_as_the_value_in_the_file(case):
    data = bytes.fromhex(case["hex"])
    assert loads_bounded(data) == case["value"]
    assert loads_bounded(bytearray(data)) == case["value"]
    assert decode_fragment(case["fragment"]) == case["value"]
    assert hashlib.sha256(jcs(case["value"])).hexdigest() == case["jcs_sha256"]


@pytest.mark.parametrize("case", REFUSED, ids=lambda c: c["id"])
def test_a_refused_text_is_refused_as_malformed(case):
    data = bytes.fromhex(case["hex"])
    with pytest.raises(ValueError):
        loads_bounded(data)
    with pytest.raises(ValueError):
        loads_bounded(bytearray(data))
    with pytest.raises(ValueError):
        decode_fragment(case["fragment"])


def test_a_str_with_a_byte_order_mark_is_refused():
    with pytest.raises(ValueError):
        loads_bounded('﻿{"a":"b"}')


@pytest.mark.parametrize("value", [1, True, ["a"], {"a": 1}, None])
def test_a_capsule_id_that_is_not_a_string_reports_only_field_not_string(value):
    capsule = dict(base_executed())
    capsule["capsule_id"] = value
    codes = [f.code for f in verify(capsule).findings]
    assert "field_not_string" in codes
    assert "capsule_id_malformed" not in codes


@pytest.mark.parametrize(
    ("value", "code"),
    [
        ("NaN", "float_in_digest_field"),
        ("Infinity", "float_in_digest_field"),
        ("-Infinity", "float_in_digest_field"),
        ("1.5", "float_in_digest_field"),
        ("1e2", "float_in_digest_field"),
        ('"\\ud800"', "capsule_id_uncomputable"),
        ('"\\udc00"', "capsule_id_uncomputable"),
    ],
)
def test_non_integer_numbers_and_lone_surrogates_are_refused(value, code):
    # The reader refuses the text, or reads it and verify reports the code (#1044).
    base = base_executed()
    base["effect"]["note"] = "SENTINEL"
    text = json.dumps(base).replace('"SENTINEL"', value)
    try:
        capsule = loads_bounded(text.encode("utf-8"))
    except ValueError:
        return
    assert code in {f.code for f in verify(capsule).findings}
