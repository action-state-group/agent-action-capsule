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
    monkeypatch.setattr(smt, "clone_url", lambda r: repo.as_uri())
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
    env = {smt.LEAK: json.dumps(json.dumps({"cls": ["Aa", "multi\nline", "50%"]})), smt.NEUTRALITY: NEUT_JSON}
    strings = smt.all_terms(env)
    # terms, class names and allow phrases are all masked
    assert {"Aa", "multi\nline", "50%", "cls", NEUT_TERM, "substring", "Allowedphrase"} <= set(strings)
    lines = smt.mask_lines(strings)
    assert "::add-mask::Aa" in lines and "::add-mask::aa" in lines
    assert f"::add-mask::{NEUT_TERM}" in lines and f"::add-mask::{NEUT_TERM.lower()}" in lines
    assert "::add-mask::multi%0Aline" in lines and "::add-mask::50%25" in lines
    assert not any("\n" in line or "\r" in line for line in lines)
    for bad in ({smt.LEAK: "{}", smt.NEUTRALITY: NEUT_JSON}, {smt.LEAK: "[]", smt.NEUTRALITY: NEUT_JSON},
                {smt.LEAK: "not json", smt.NEUTRALITY: NEUT_JSON}, {smt.NEUTRALITY: NEUT_JSON},
                {smt.LEAK: LEAK_JSON, smt.NEUTRALITY: json.dumps({"allow_phrases": ["x"]})}):
        with pytest.raises(Exception):
            smt.all_terms(bad)


def test_hit_in_merged_pr_is_counted_and_nothing_is_revealed(remote, capfd):
    inv = f"{SELF}#4242@{remote['bad']}"
    assert smt.main(env_for(inv)) == 1
    out = "".join(capfd.readouterr())
    assert f"::add-mask::{LEAK_TERM}" in out and f"::add-mask::{LEAK_TERM.lower()}" in out
    assert "scanned 1 of 1 pull requests, 1 changed files, 1 file(s) with a hit in 1 pull request(s)" in out
    assert "total: scanned 1 of 1 pull requests, 1 file(s) with a hit in 1 pull request(s), 0 not scanned" in out
    assert_quiet(out, "4242", remote["bad"])


def test_clean_pr_exits_zero(remote, capfd):
    assert smt.main(env_for(f"{SELF}#5@{remote['later']}")) == 0
    out = "".join(capfd.readouterr())
    assert "0 file(s) with a hit in 0 pull request(s)" in out
    assert_quiet(out)


def test_open_pr_uses_the_frozen_base_after_main_advances(remote, capfd):
    # main (later) already contains the head; a base recomputed from main would give an empty diff.
    inv = f"{SELF}#9@{remote['bad']}:{remote['base']}"
    assert smt.main(env_for(inv)) == 1
    out = "".join(capfd.readouterr())
    assert "1 changed files, 1 file(s) with a hit in 1 pull request(s)" in out
    assert_quiet(out, "9@")


def test_unscannable_input_reports_type_only(remote, monkeypatch, capfd):
    monkeypatch.setattr(smt, "clone_url", lambda r: "/nonexistent/path")
    assert smt.main(env_for(f"{SELF}#1@{remote['bad']}")) == 2
    out = "".join(capfd.readouterr())
    assert "NOT SCANNED" in out and "total: scanned 0 of 1" in out
    assert_quiet(out)
    # a sha the clone does not have
    monkeypatch.setattr(smt, "clone_url", lambda r: remote["repo"].as_uri())
    assert smt.main(env_for(f"{SELF}#1@{'c' * 40}")) == 2
    assert_quiet("".join(capfd.readouterr()))


def test_bad_input_is_rejected_before_any_clone(monkeypatch, capfd):
    def boom(*a, **k):
        raise AssertionError("cloned")
    monkeypatch.setattr(smt, "prepare", boom)
    assert smt.main(env_for("other/repo#1@" + "a" * 40)) == 2
    assert smt.main({"INVENTORY": f"{SELF}#1@{'a' * 40}", smt.LEAK: "oops", smt.NEUTRALITY: NEUT_JSON}) == 2
    out = "".join(capfd.readouterr())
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


def test_open_pr_head_only_on_its_pull_ref(remote, monkeypatch, capfd):
    calls = []
    real_run = smt.run
    monkeypatch.setattr(smt, "run", lambda *a, **k: (calls.append(a), real_run(*a, **k))[1])
    repo = remote["repo"]
    git(repo, "checkout", "-q", "-b", "side", remote["base"])
    head = commit(repo, {"side.md": f"has {LEAK_TERM}\n"}, "side")
    git(repo, "update-ref", "refs/pull/77/head", head)
    git(repo, "checkout", "-q", "main")
    git(repo, "branch", "-q", "-D", "side")  # the head is now reachable only through refs/pull/77/head
    assert smt.main(env_for(f"{SELF}#77@{head}:{remote['base']}")) == 1
    out = "".join(capfd.readouterr())
    assert "1 file(s) with a hit in 1 pull request(s)" in out
    assert any(c[:2] == ("git", "fetch") and c[-1] == "refs/pull/77/head" for c in calls)
    assert_quiet(out, "side.md", "77@")


def test_path_holding_a_line_marker_is_still_counted(remote, capfd):
    odd = "docs/note:12:rev.md"
    repo = remote["repo"]
    git(repo, "checkout", "-q", remote["later"])
    odd_commit = commit(repo, {odd: f"has {LEAK_TERM}\n"}, "odd")
    git(repo, "checkout", "-q", "-B", "main")
    assert smt.main(env_for(f"{SELF}#3@{odd_commit}")) == 1
    out = "".join(capfd.readouterr())
    assert "1 file(s) with a hit in 1 pull request(s)" in out
    assert_quiet(out, "note:12")


def test_scanner_that_prints_a_term_and_fails_reveals_nothing(remote, monkeypatch, capfd):
    class Noisy:
        def load_terms(self):
            return {}

        def scan(self, root, terms):
            print(f"matched {LEAK_TERM} in {SECRET_PATH}")
            print(f"stderr {NEUT_TERM}", file=sys.stderr)
            raise RuntimeError(f"{LEAK_TERM} {SECRET_PATH}")

    monkeypatch.setattr(smt, "load", lambda path, name: Noisy())
    assert smt.main(env_for(f"{SELF}#1@{remote['bad']}")) == 2
    out = "".join(capfd.readouterr())
    assert "NOT SCANNED (RuntimeError)" in out
    assert_quiet(out)


def test_scanner_that_exits_reveals_nothing(remote, monkeypatch, capfd):
    class Exits:
        def load_terms(self):
            print(f"bad list {LEAK_TERM}", file=sys.stderr)
            raise SystemExit(2)

        def scan(self, root, terms):
            raise AssertionError("unreachable")

    monkeypatch.setattr(smt, "load", lambda path, name: Exits())
    assert smt.main(env_for(f"{SELF}#1@{remote['bad']}")) == 2
    out = "".join(capfd.readouterr())
    assert "NOT SCANNED (SystemExit)" in out
    assert_quiet(out)


def test_a_clean_change_is_not_blamed_for_a_longer_tracked_name(remote, capfd):
    repo = remote["repo"]
    git(repo, "checkout", "-q", remote["later"])
    commit(repo, {"docs/a.md:old.md": f"has {LEAK_TERM}\n"}, "longer name, already on main")
    only_a = commit(repo, {"docs/a.md": "clean\n"}, "touch only the short name")
    git(repo, "checkout", "-q", "-B", "main")
    assert smt.main(env_for(f"{SELF}#6@{only_a}")) == 0
    out = "".join(capfd.readouterr())
    assert "0 file(s) with a hit in 0 pull request(s)" in out


def test_leak_list_may_use_allow_phrases_as_a_class_name():
    env = {smt.LEAK: json.dumps({"allow_phrases": ["Synthetic"]}), smt.NEUTRALITY: NEUT_JSON}
    assert "Synthetic" in smt.all_terms(env)


def test_ambiguous_hit_location_fails_the_scan_instead_of_reporting_zero(remote, monkeypatch, capfd):
    class Reports:  # a scanner whose entry "docs/a.md:1:2: ..." fits two tracked names
        def load_terms(self):
            return {}

        def _load_config(self):
            return None, ()

        def scan(self, root, terms, *rest, **kw):
            return [], ["docs/a.md:1:2: text"]

    monkeypatch.setattr(smt, "load", lambda path, name: Reports())
    repo = remote["repo"]
    git(repo, "checkout", "-q", remote["later"])
    commit(repo, {"docs/a.md:1": "clean\n"}, "a name that looks like a line marker")
    bad = commit(repo, {"docs/a.md": f"x\nhas {LEAK_TERM}\n"}, "short name with a hit")
    git(repo, "checkout", "-q", "-B", "main")
    assert smt.main(env_for(f"{SELF}#8@{bad}")) == 2
    out = "".join(capfd.readouterr())
    assert "NOT SCANNED (RuntimeError)" in out
    assert_quiet(out)


def test_foreign_scanner_stays_at_its_pin_when_a_change_is_checked_out(remote, monkeypatch, tmp_path):
    foreign = "Mesh-LLM/capsules-plugin"
    monkeypatch.setitem(smt.PINS, foreign, remote["base"])
    work = tmp_path / "work"
    work.mkdir()
    trusted, snapshot = smt.prepare(foreign, work)
    git(snapshot, "checkout", "-q", "--force", remote["bad"])
    assert trusted != snapshot
    assert git(trusted, "rev-parse", "HEAD") == remote["base"]
    monkeypatch.setitem(smt.PINS, foreign, "d" * 40)
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(RuntimeError):
        smt.prepare(foreign, other)
