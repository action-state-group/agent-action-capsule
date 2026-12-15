#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Count term hits in pull requests that no leak check has covered, without printing any.

Run by .github/workflows/scan-merged-terms.yml (workflow_dispatch only). The two secret term
lists arrive in the LEAK_LINT_TERMS and NEUTRALITY_TERMS environment variables; the pull
requests to scan arrive in INVENTORY. This repository and its Actions logs are public, so the
only things printed are aggregate counts per repository and a total: never a pull request
number, path, hash, term or line, and a scanner's error is reported by exception type only.

INVENTORY holds entries separated by whitespace or commas:

    <repo>#<number>@<merge-sha>            a merged pull request, compared with its first parent
    <repo>#<number>@<head-sha>:<base-sha>  an open pull request, compared with a frozen base

<repo> must be one of SCANNERS. Each repository is cloned over HTTPS without a token (all are
public) and each change is checked out and scanned by that repository's own scanner, which is
pinned to a reviewed commit (PINS) and loaded from there, never from the scanned change. A
scanner sees only the one secret it needs. Every parsed term is registered with ::add-mask::
before any scan, as a second line of defence.

Exit 0 = everything scanned, no hit; 1 = hit(s); 2 = something could not be scanned.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
LEAK, NEUTRALITY = "LEAK_LINT_TERMS", "NEUTRALITY_TERMS"
SECRETS = (LEAK, NEUTRALITY)

# The scanners that run on each repository's changes, and the one secret each kind needs.
SCANNERS = {
    "action-state-group/capsule-viewer": ["leak"],
    "action-state-group/agent-action-capsule": ["leak", "neutrality-py"],
    "Mesh-LLM/capsules-plugin": ["neutrality-mjs"],
}
NEEDS = {"leak": LEAK, "neutrality-py": NEUTRALITY, "neutrality-mjs": NEUTRALITY}

# Reviewed commits of the foreign scanners (main of each repository on 2026-12-15). This
# repository's own scanners come from the checkout the workflow runs on (ROOT).
PINS = {
    "action-state-group/capsule-viewer": "92f91273327c897529da1f7866999f2faa4b8494",
    "Mesh-LLM/capsules-plugin": "eafcffb45e3afe6ff7a12fa9afac66db91675240",
}
SELF = "action-state-group/agent-action-capsule"

NODE = """
const m = await import(process.argv[1]);
const found = m.scan(process.argv[2], m.compile(m.parseTerms(process.env.NEUTRALITY_TERMS)));
process.stdout.write(JSON.stringify(found.map((o) => o.where)));
"""

ENTRY = re.compile(r"^(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(?P<n>\d+)@(?P<sha>[0-9a-f]{40})(?::(?P<base>[0-9a-f]{40}))?$")
SAFE_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "GIT_TERMINAL_PROMPT")


def clone_url(repo):
    return f"https://github.com/{repo}.git"


def clean_env():
    """The environment for a child process: never either secret."""
    env = {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def run(*cmd, cwd=None, env=None):
    """Output stays in memory; a failure never echoes it."""
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=900, env=env or clean_env())
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} {cmd[1]} failed")
    return r.stdout


def parse_inventory(text):
    """[(repo, number, head, base or None)]; raises ValueError before anything is cloned."""
    entries = []
    for token in re.split(r"[\s,]+", text.strip()):
        if not token:
            continue
        m = ENTRY.match(token)
        if not m or m["repo"] not in SCANNERS:
            raise ValueError("bad inventory entry")
        entries.append((m["repo"], int(m["n"]), m["sha"], m["base"]))
    if not entries:
        raise ValueError("empty inventory")
    return entries


def _walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if key != "allow_phrases":
                yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)


def all_terms(env=None):
    """Every term of both lists, in its original spelling. Raises ValueError, never echoing."""
    env = os.environ if env is None else env
    terms = []
    for var in SECRETS:
        cfg = json.loads(env[var])
        if isinstance(cfg, str):
            cfg = json.loads(cfg)
        if not isinstance(cfg, dict):
            raise ValueError("bad list")
        found = [t for t in _walk_strings(cfg) if t]
        if not found:
            raise ValueError("no terms")
        terms += found
    return terms


def mask_lines(terms):
    """::add-mask:: commands for each term in its original and lowercase spelling.

    A command is one line, so a term holding a line break is left to the runner's masking of
    the whole secret.
    """
    seen = []
    for term in terms:
        for spelling in (term, term.lower()):
            if spelling not in seen and "\n" not in spelling and "\r" not in spelling:
                seen.append(spelling)
    return [f"::add-mask::{s}" for s in seen]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def only_secret(var, secrets):
    """Within the block, os.environ holds *var* and neither other secret."""
    saved = {v: os.environ.get(v) for v in SECRETS}
    try:
        for v in SECRETS:
            os.environ.pop(v, None)
        os.environ[var] = secrets[var]
        yield
    finally:
        for v, value in saved.items():
            os.environ.pop(v, None)
            if value is not None:
                os.environ[v] = value


def location_path(entry):
    return re.match(r"(.*?):\d+(?::|$)", entry, re.S).group(1)


def hit_paths(kind, trusted, snapshot, key, secrets):
    """The paths of *snapshot* on which the trusted scanner matches a term."""
    var = NEEDS[kind]
    sink = io.StringIO()
    with only_secret(var, secrets), contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        if kind == "leak":
            lint = load(trusted / ".github" / "leak_lint.py", f"leak_{key}")
            _, found = lint.scan(snapshot, lint.load_terms())
        elif kind == "neutrality-py":
            scanner = load(trusted / ".github" / "neutrality_scan.py", f"neutral_{key}")
            pattern, allow = scanner._load_config()
            found = scanner.scan(snapshot, pattern, allow, reveal=False)
        else:
            script = (trusted / "scripts" / "neutrality-scan.mjs").as_uri()
            env = clean_env()
            env[var] = secrets[var]
            found = json.loads(run("node", "--input-type=module", "-e", NODE, script, str(snapshot), env=env))
    return {location_path(entry) for entry in found}


def scan_change(repo, trusted, snapshot, base, sha, key, secrets):
    """(files the change touches, those of them with a hit) for *sha* compared with *base*."""
    run("git", "checkout", "-q", "--force", sha, cwd=snapshot)
    changed = {os.fsdecode(p) for p in run(
        "git", "diff", "--name-only", "-z", "--no-renames", "--diff-filter=d",
        base, sha, cwd=snapshot).split(b"\0") if p}
    found = set()
    for kind in SCANNERS[repo]:
        found |= hit_paths(kind, trusted, snapshot, key, secrets) & changed
    return changed, found


def prepare(repo, tmp):
    """Clone *repo*; return (trusted scanner checkout, detached snapshot worktree)."""
    clone = Path(tmp).resolve() / repo.replace("/", "__")
    run("git", "clone", "-q", clone_url(repo), str(clone))
    snapshot = Path(f"{clone}__snapshot")
    run("git", "worktree", "add", "-q", "--detach", str(snapshot), cwd=clone)
    if repo == SELF:
        return ROOT, snapshot
    pin = PINS[repo]
    run("git", "checkout", "-q", "--detach", pin, cwd=clone)
    if run("git", "rev-parse", "HEAD", cwd=clone).decode().strip() != pin:
        raise RuntimeError("scanner commit mismatch")
    return clone, snapshot


def scan_repo(repo, entries, trusted, snapshot, secrets):
    """Counts for one repository: (scanned, failed, changed files, hit files, hit pull requests)."""
    scanned = failed = files = hit_files = hit_prs = 0
    for number, sha, base in entries:
        try:
            changed, here = scan_change(repo, trusted, snapshot, base or f"{sha}^1", sha, f"{number}", secrets)
        except BaseException as exc:  # a scanner exits on a bad list; never echo its text
            if isinstance(exc, KeyboardInterrupt):
                raise
            print(f"{repo}: a pull request was NOT SCANNED ({type(exc).__name__})")
            failed += 1
            continue
        scanned += 1
        files += len(changed)
        hit_files += len(here)
        hit_prs += bool(here)
    return scanned, failed, files, hit_files, hit_prs


def main(env=None):
    env = os.environ if env is None else env
    try:
        entries = parse_inventory(env.get("INVENTORY", ""))
        terms = all_terms(env)
        secrets = {v: env[v] for v in SECRETS}
    except Exception as exc:
        print(f"Bad input ({type(exc).__name__}): INVENTORY, LEAK_LINT_TERMS and NEUTRALITY_TERMS must be set and valid.")
        return 2
    for line in mask_lines(terms):
        print(line)
    totals = [0, 0, 0, 0, 0]
    by_repo = {}
    for repo, number, sha, base in entries:
        by_repo.setdefault(repo, []).append((number, sha, base))
    with tempfile.TemporaryDirectory() as tmp:
        for repo, items in by_repo.items():
            try:
                trusted, snapshot = prepare(repo, tmp)
            except Exception as exc:
                print(f"{repo}: NOT SCANNED, {len(items)} pull request(s) ({type(exc).__name__} while preparing)")
                totals[1] += len(items)
                continue
            counts = scan_repo(repo, items, trusted, snapshot, secrets)
            print(f"{repo}: scanned {counts[0]} of {len(items)} pull requests, {counts[2]} changed files, "
                  f"{counts[3]} file(s) with a hit in {counts[4]} pull request(s)")
            totals = [a + b for a, b in zip(totals, counts)]
    print(f"total: scanned {totals[0]} of {len(entries)} pull requests, {totals[3]} file(s) with a hit "
          f"in {totals[4]} pull request(s), {totals[1]} not scanned")
    return 2 if totals[1] else 1 if totals[3] else 0


if __name__ == "__main__":
    raise SystemExit(main())
