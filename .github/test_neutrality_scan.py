# SPDX-License-Identifier: BSD-3-Clause
"""Tests for neutrality_scan.py, each against a throwaway `git init` tree.

The term list is a secret in CI, so these tests supply their own SYNTHETIC terms through
NEUTRALITY_TERMS; none of them is a real entry.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCAN = Path(__file__).with_name("neutrality_scan.py")
TERM = "zzqstandin"


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    return repo


def _run(repo: Path, *args: str, **env: str) -> subprocess.CompletedProcess:
    """One scan of `repo`. CI's own variables are dropped, so a case sets what it means."""
    base = {
        k: v for k, v in os.environ.items()
        if not k.startswith("NEUTRALITY_") and k != "GITHUB_ACTIONS"
    }
    base["NEUTRALITY_TERMS"] = json.dumps({"substring": [TERM]})
    return subprocess.run(
        [sys.executable, str(SCAN), str(repo), *args],
        capture_output=True, text=True, env={**base, **env},
    )


# ---- redaction --------------------------------------------------------------------------------

@pytest.mark.parametrize("env", [
    {},
    {"NEUTRALITY_REVEAL": "false"},
    {"NEUTRALITY_REVEAL": "1", "GITHUB_ACTIONS": "true"},
])
def test_a_hit_prints_only_a_constant_verdict(tmp_path, env):
    repo = _repo(tmp_path, {"leaky-name.md": f"one {TERM} here\n"})
    first = _run(repo, **env)
    assert first.returncode == 1
    out = first.stdout + first.stderr
    assert TERM not in out and "leaky-name" not in out, out

    # Nothing in the output varies with how many hits there are, or where.
    _repo(tmp_path, {"other.md": f"{TERM}\n{TERM}\n"})
    second = _run(repo, **env)
    assert second.returncode == 1
    assert (second.stdout, second.stderr) == (first.stdout, first.stderr)


def test_the_local_opt_in_names_file_line_and_term(tmp_path):
    repo = _repo(tmp_path, {"a.md": f"clean\n{TERM}\n"})
    result = _run(repo, NEUTRALITY_REVEAL="1")
    assert result.returncode == 1
    assert f"a.md:2: '{TERM}'" in result.stdout


# ---- page text --------------------------------------------------------------------------------

PAGE_DIRS = ("docs-site/content", "docs-site/app", "docs-site/components")
PAGE_FILES = {
    "docs-site/content/index.mdx": "# Home\n",
    "docs-site/app/layout.tsx": "export default 1\n",
    "docs-site/components/data.tsx": "export default 1\n",
}
PAGE_ARGS = tuple(a for d in PAGE_DIRS for a in ("--page-dir", d))


@pytest.mark.parametrize("name", [
    "docs-site/content/page.mdx", "docs-site/components/part.tsx",
    "docs-site/content/_meta.js", "figures/card.svg",
])
def test_a_term_in_a_page_file_fails_then_passes(tmp_path, name):
    repo = _repo(tmp_path, {**PAGE_FILES, name: f"// {TERM}\n"})
    assert _run(repo, *PAGE_ARGS).returncode == 1
    _repo(tmp_path, {name: "// clean\n"})
    green = _run(repo, *PAGE_ARGS)
    assert green.returncode == 0, green.stdout + green.stderr


@pytest.mark.parametrize("folder", PAGE_DIRS)
@pytest.mark.parametrize("instead", [None, ("blank.mdx", " \n\n"), ("data.json", '{"a": 1}\n'),
                                     ("_meta.js", "export default {}\n"), ("card.svg", "<svg/>\n")])
def test_a_page_folder_with_no_page_text_fails_closed(tmp_path, folder, instead):
    files = {k: v for k, v in PAGE_FILES.items() if not k.startswith(folder + "/")}
    if instead:
        files[f"{folder}/{instead[0]}"] = instead[1]
    result = _run(_repo(tmp_path, files), *PAGE_ARGS)
    assert result.returncode == 2, result.stdout
    assert folder in result.stderr
    assert "OK" not in result.stdout


def test_a_page_folder_holding_only_a_link_fails_closed(tmp_path):
    files = {k: v for k, v in PAGE_FILES.items() if not k.startswith("docs-site/app/")}
    repo = _repo(tmp_path, files)
    (repo / "docs-site/app").mkdir(parents=True)
    (repo / "docs-site/app/page.tsx").symlink_to(repo / "docs-site/components/data.tsx")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    assert _run(repo, *PAGE_ARGS).returncode == 2


def test_a_page_with_a_non_ascii_name_is_read(tmp_path):
    repo = _repo(tmp_path, {"docs-site/content/café.mdx": f"{TERM}\n"})
    result = _run(repo, NEUTRALITY_REVEAL="1")
    assert result.returncode == 1
    assert "café.mdx:1" in result.stdout


def test_an_untracked_page_cannot_satisfy_a_folder_git_cannot_list(tmp_path):
    page = tmp_path / "docs-site/content/index.mdx"
    page.parent.mkdir(parents=True)
    page.write_text("# Home\n", encoding="utf-8")
    result = _run(tmp_path, "--page-dir", "docs-site/content", GIT_CEILING_DIRECTORIES=str(tmp_path.parent))
    assert result.returncode == 2, result.stdout
    assert "OK" not in result.stdout


# ---- adoption claims in page files ------------------------------------------------------------

# Built from parts, so that this file holds no claim for the scan of this repository to find.
CLAIM = " ".join(("Buzz", "uses", "this profile."))


@pytest.mark.parametrize("name", ["a.mdx", "a.tsx", "a.svg", "a.js"])
def test_an_adoption_claim_in_a_page_file_fails_then_passes(tmp_path, name):
    repo = _repo(tmp_path, {name: CLAIM + "\n"})
    claims = subprocess.run(
        [sys.executable, str(SCAN), "--claims-only", str(repo)], capture_output=True, text=True
    )
    assert claims.returncode == 1 and name in claims.stdout, claims.stdout
    # The full scan too, with a term list that matches nothing: the constant verdict.
    full = _run(repo)
    assert full.returncode == 1
    assert name not in full.stdout and "Buzz" not in full.stdout, full.stdout
    _repo(tmp_path, {name: "clean\n"})
    assert _run(repo).returncode == 0


@pytest.mark.parametrize("args", [(".", "--page-dir", "nowhere"), ("--page-dir=nowhere",)])
def test_claims_only_refuses_arguments_it_would_ignore(tmp_path, args):
    repo = _repo(tmp_path, {"a.md": "clean\n"})
    result = subprocess.run(
        [sys.executable, str(SCAN), "--claims-only", *args], cwd=repo, capture_output=True, text=True
    )
    assert result.returncode == 2, result.stdout


# ---- source text ------------------------------------------------------------------------------

@pytest.mark.parametrize("suffix", [".ts", ".mjs", ".css", ".sh", ".sol", ".jsonl"])
def test_a_term_in_a_source_file_fails_then_passes(tmp_path, suffix):
    name = f"src/a{suffix}"
    repo = _repo(tmp_path, {name: f"// {TERM}\n"})
    assert _run(repo).returncode == 1
    _repo(tmp_path, {name: "// clean\n"})
    green = _run(repo)
    assert green.returncode == 0, green.stdout + green.stderr
