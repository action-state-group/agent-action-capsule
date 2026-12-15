#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for scan_merged_terms.py. Every term here is synthetic; none is a real entry.

The scanned "repositories" are throwaway local git repositories reached through clone_url, and
the scanners are this repository's own (the SELF path), so no network and no real list is used.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan_merged_terms as smt  # noqa: E402

SELF = smt.SELF
LEAK_TERM = "Zorblax"
NEUT_TERM = "Quuxify"
LEAK_JSON = json.dumps({"class-a": [LEAK_TERM]})
NEUT_JSON = json.dumps({"substring": [NEUT_TERM], "allow_phrases": ["Allowedphrase"]})
SECRET_PATH = "docs/hidden-name.md"
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]


def git(cwd, *args):
    r = subprocess.run([*GIT, *args], cwd=cwd, capture_output=True, text=True, check=True)
    return r.stdout.strip()


def commit(repo, files, message):
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def remote(tmp_path, monkeypatch):
    """A local repository standing in for SELF's remote: a clean base, a bad commit, a later one."""
    repo = tmp_path / "remote"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    base = commit(repo, {"README.md": "clean\n"}, "base")
    bad = commit(repo, {SECRET_PATH: f"a line with {LEAK_TERM} in it\n"}, "bad")
    later = commit(repo, {"other.md": "also clean\n"}, "later")
    monkeypatch.setattr(smt, "clone_url", lambda r: str(repo))
    return {"base": base, "bad": bad, "later": later, "repo": repo}


def env_for(inventory):
    return {"INVENTORY": inventory, smt.LEAK: LEAK_JSON, smt.NEUTRALITY: NEUT_JSON,
            "PATH": os.environ["PATH"]}


def non_mask(out):
    return "\n".join(line for line in out.splitlines() if not line.startswith("::add-mask::"))


def assert_quiet(out, *extra):
    body = non_mask(out)
    for secret in (LEAK_TERM, LEAK_TERM.lower(), NEUT_TERM, NEUT_TERM.lower(), SECRET_PATH, "hidden-name",
                   "a line with", *extra):
        assert secret not in body


def test_parse_inventory():
    sha, base = "a" * 40, "b" * 40
    assert smt.parse_inventory(f"{SELF}#7@{sha}, {SELF}#8@{sha}:{base}\n") == [
        (SELF, 7, sha, None), (SELF, 8, sha, base)]
    for bad in ("", f"other/repo#1@{sha}", f"{SELF}#1@{sha[:39]}", f"{SELF}#x@{sha}",
                f"{SELF}#1@{sha};rm", f"{SELF}#1@{sha}:{base[:10]}"):
        with pytest.raises(ValueError):
            smt.parse_inventory(bad)


def test_all_terms_and_masks():
    env = {smt.LEAK: json.dumps(json.dumps({"c": ["Aa", "multi\nline"]})), smt.NEUTRALITY: NEUT_JSON}
    terms = smt.all_terms(env)
    assert sorted(terms) == sorted(["Aa", "multi\nline", NEUT_TERM])  # allow_phrases skipped
    lines = smt.mask_lines(terms)
    assert "::add-mask::Aa" in lines and "::add-mask::aa" in lines
    assert f"::add-mask::{NEUT_TERM}" in lines and f"::add-mask::{NEUT_TERM.lower()}" in lines
    assert not any("\n" in line for line in lines)
    for bad in ({smt.LEAK: "{}", smt.NEUTRALITY: NEUT_JSON}, {smt.LEAK: "[]", smt.NEUTRALITY: NEUT_JSON},
                {smt.LEAK: "not json", smt.NEUTRALITY: NEUT_JSON}, {smt.NEUTRALITY: NEUT_JSON}):
        with pytest.raises(Exception):
            smt.all_terms(bad)


def test_hit_in_merged_pr_is_counted_and_nothing_is_revealed(remote, capsys):
    inv = f"{SELF}#4242@{remote['bad']}"
    assert smt.main(env_for(inv)) == 1
    out = capsys.readouterr().out
    assert f"::add-mask::{LEAK_TERM}" in out and f"::add-mask::{LEAK_TERM.lower()}" in out
    assert "scanned 1 of 1 pull requests, 1 changed files, 1 file(s) with a hit in 1 pull request(s)" in out
    assert "total: scanned 1 of 1 pull requests, 1 file(s) with a hit in 1 pull request(s), 0 not scanned" in out
    assert_quiet(out, "4242", remote["bad"])


def test_clean_pr_exits_zero(remote, capsys):
    assert smt.main(env_for(f"{SELF}#5@{remote['later']}")) == 0
    out = capsys.readouterr().out
    assert "0 file(s) with a hit in 0 pull request(s)" in out
    assert_quiet(out)


def test_open_pr_uses_the_frozen_base_after_main_advances(remote, capsys):
    # main (later) already contains the head; a base recomputed from main would give an empty diff.
    inv = f"{SELF}#9@{remote['bad']}:{remote['base']}"
    assert smt.main(env_for(inv)) == 1
    out = capsys.readouterr().out
    assert "1 changed files, 1 file(s) with a hit in 1 pull request(s)" in out
    assert_quiet(out, "9@")


def test_unscannable_input_reports_type_only(remote, monkeypatch, capsys):
    monkeypatch.setattr(smt, "clone_url", lambda r: "/nonexistent/path")
    assert smt.main(env_for(f"{SELF}#1@{remote['bad']}")) == 2
    out = capsys.readouterr().out
    assert "NOT SCANNED" in out and "total: scanned 0 of 1" in out
    assert_quiet(out)
    # a sha the clone does not have
    monkeypatch.setattr(smt, "clone_url", lambda r: str(remote["repo"]))
    assert smt.main(env_for(f"{SELF}#1@{'c' * 40}")) == 2
    assert_quiet(capsys.readouterr().out)


def test_bad_input_is_rejected_before_any_clone(monkeypatch, capsys):
    def boom(*a, **k):
        raise AssertionError("cloned")
    monkeypatch.setattr(smt, "prepare", boom)
    assert smt.main(env_for("other/repo#1@" + "a" * 40)) == 2
    assert smt.main({"INVENTORY": f"{SELF}#1@{'a' * 40}", smt.LEAK: "oops", smt.NEUTRALITY: NEUT_JSON}) == 2
    out = capsys.readouterr().out
    assert "Bad input" in out and "oops" not in out


def test_each_scanner_sees_only_its_own_secret(monkeypatch):
    monkeypatch.setenv(smt.LEAK, "L-original")
    monkeypatch.setenv(smt.NEUTRALITY, "N-original")
    secrets = {smt.LEAK: "L-new", smt.NEUTRALITY: "N-new"}
    with smt.only_secret(smt.LEAK, secrets):
        assert os.environ[smt.LEAK] == "L-new" and smt.NEUTRALITY not in os.environ
    with smt.only_secret(smt.NEUTRALITY, secrets):
        assert os.environ[smt.NEUTRALITY] == "N-new" and smt.LEAK not in os.environ
    assert os.environ[smt.LEAK] == "L-original" and os.environ[smt.NEUTRALITY] == "N-original"
    assert smt.LEAK not in smt.clean_env() and smt.NEUTRALITY not in smt.clean_env()


def test_pins_cover_every_foreign_repository():
    foreign = set(smt.SCANNERS) - {SELF}
    assert foreign == set(smt.PINS)
    assert all(len(p) == 40 for p in smt.PINS.values())
