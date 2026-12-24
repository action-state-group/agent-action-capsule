#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Neutrality gate — fail the build if reserved vocabulary appears in this repo.

This repository is a neutral public surface. A small set of concepts is
reserved and must not appear here. The reserved list is deliberately NOT stored
in this repository — a public gate that enumerated the terms would itself
disclose them. Instead the list is supplied at run time via the
``NEUTRALITY_TERMS`` repository secret, and this script is pure matching logic
parameterized by that secret.

Fail-closed: if the secret is absent/empty the gate errors (exit 2) rather than
passing silently — a missing list must never read as "clean".

Secret schema (JSON):
    {"substring": [...], "word": [...], "allow_phrases": [...]}
  - substring   : matched case-insensitively anywhere
  - word        : matched case-insensitively at word boundaries (low-collision
                  short names that must not false-positive inside other words)
  - allow_phrases: already-public sentences that legitimately carry a token; a
                  match is exempt ONLY when it falls inside the span of such a
                  phrase on the same line — not every occurrence of the token on
                  the line (two-occurrence fix: track spans, not just presence).

Reading: only regular files inside the scanned root are read. A path whose
own name or any parent directory is a symbolic link, or that resolves outside
the root, is skipped and never opened. The root is untrusted content on a fork
run, and a link could otherwise point the scanner at a file outside it.

Output redaction: a full scan prints matched terms only when
``NEUTRALITY_REVEAL`` is set to a truthy value (``1``, ``true``, ``yes``,
``on``). Otherwise, ``false`` included, a failing run prints one constant
verdict: no term, path, line or count. Opt in on a local run only. CI never
does: the workflow pins it to ``"false"`` on every event, because the Actions
log is public and GitHub masks only the whole ``NEUTRALITY_TERMS`` value, not
each term this script parses out of it; under GitHub Actions
(``GITHUB_ACTIONS=true``) the opt-in is refused outright. For the detail behind
a red CI run,
run the scanner locally with ``NEUTRALITY_REVEAL=1`` and the term list in
``NEUTRALITY_TERMS``. ``--claims-only`` needs no secret and always prints
claim locations, since the claim rule is public.

Third-party adoption claims (public rule, no secret involved): open-source
projects used as reference examples may be NAMED here, but no text may claim
or imply that such a project uses, adopts, endorses or integrates this work.
The project names and claim shapes are public (naming the project is not the
problem; the claim is), so they live in this file as ``REFERENCE_PROJECTS`` and
the patterns built from it. A sentence that negates the claim (the disclaimer
"not adopted, endorsed, or used by the X project") passes: a hit is exempt
when a negation word precedes it in the same sentence. Matching runs over the
whole file, so a claim wrapped across a line break is still caught. This
script is excluded from that check by path, because its self-test carries the
claim shapes it bans.

Dependency allowlist (public rule, no secret involved; ``--deps``): the
dependency declarations of every tracked ``go.mod``, ``Cargo.toml``,
``pyproject.toml`` and ``package.json`` may name an action-state-group
repository only when ``.github/neutrality-dependencies.json`` lists it, with
every package name and alias the manifests use for it. The scanner reads two
copies of that file: the one next to itself (the base; in CI the trusted base
checkout) and the one in the scanned tree (the head, read as data). A
dependency must be allowed by both, so a pull request cannot allow its own new
dependency, and an allowlist change cannot drop an entry still in use.
``deps_problems`` states the rule exactly.

Page folders: ``--page-dir DIR`` (repeatable, relative to ROOT) makes the gate
fail (exit 2) unless the scan read page text (a non-blank ``.mdx`` or ``.tsx``
file) under DIR, so a page folder that moved or stopped being read cannot pass
as clean.

Usage: python .github/neutrality_scan.py [ROOT=.] [--page-dir DIR]...
       python .github/neutrality_scan.py --self-test
       python .github/neutrality_scan.py --claims-only [ROOT=.]   (no secret needed)
       python .github/neutrality_scan.py --deps ROOT [--base-allowlist PATH]
                                                                  (no secret needed)
Exit 0 = clean; 1 = reserved vocabulary, an adoption claim or a dependency outside
the allowlist found (file:line only with NEUTRALITY_REVEAL truthy, on a local run,
for the first two); 2 = misconfig.
"""
from __future__ import annotations

import ast
import base64
import contextlib
import io
import argparse
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import zlib
import urllib.parse
from pathlib import Path

SCAN_SUFFIXES = (
    ".html", ".py", ".go", ".rs", ".md", ".rst", ".txt", ".xml", ".toml",
    ".cfg", ".yml", ".yaml", ".json", ".mdx", ".tsx", ".js", ".svg",
)

#: A site's page text: what --page-dir requires the scan to have read.
PAGE_SUFFIXES = (".mdx", ".tsx")


#: Open-source projects this repo may name as reference examples but must never
#: present as users, adopters or endorsers of its work.
REFERENCE_PROJECTS: tuple[str, ...] = ("Buzz",)

#: Files the adoption-claim check reads. Wider than SCAN_SUFFIXES (it adds the
#: TS/JS sources) because this rule is public and adding a suffix here cannot
#: change what the secret-driven check reports.
CLAIM_SUFFIXES = SCAN_SUFFIXES + (".ts", ".mjs")

#: The whole output of a failing full scan without the reveal opt-in, which is
#: every CI run. It is constant so the public log carries nothing that varies
#: with the scanned content.
CI_VERDICT = (
    "neutrality: content check failed. Details are withheld in CI; run "
    ".github/neutrality_scan.py locally with NEUTRALITY_REVEAL=1 and the term "
    "list in NEUTRALITY_TERMS to see them."
)

#: The workflow that runs this scanner in CI, checked by the self-test.
WORKFLOW_PATH = Path(__file__).resolve().parent / "workflows" / "neutrality.yml"

#: Repo-relative paths excluded from the adoption-claim check.
CLAIM_SELF_PATHS = frozenset({".github/neutrality_scan.py"})

_CLAIM_VERBS = (
    r"(?:uses|using|adopts|adopted|adopting|endorses|endorsed|endorsing"
    r"|integrates|integrated|integrating|implements|implemented|ships|shipped"
    r"|deploys|deployed|relies\s+on|depends\s+on|runs\s+on|is\s+built\s+on)"
)
_PASSIVE_VERBS = (
    r"(?:used|adopted|endorsed|integrated|implemented|shipped|deployed|relied\s+on)"
)
_ATTRIBUTED_NOUNS = (
    r"(?:profiles?|contracts?|vectors?|records?|capsules?|adoption|integration"
    r"|deployment|implementation)"
)


def _claim_pattern(projects: tuple[str, ...]) -> re.Pattern[str]:
    """Adoption-claim shapes for the named projects.

    1. active:     "Buzz uses ...", "the Buzz project has adopted ...", "Buzz integrates ..."
    2. passive:    "used by Buzz", "adopted by the Buzz project", "deployed in Buzz"
    3. possessive: "Buzz's ... profile", "Buzz's integration" (up to 3 words between)
    4. attributive:"Buzz profile(s)", "Buzz Evidence Contract profile(s)", "Buzz-native profile"
    "Buzz used as the reference example" is NOT a claim and does not match: the
    active list carries "uses", never a bare "used".
    """
    name = "(?:" + "|".join(re.escape(p) for p in projects) + ")"
    proj = rf"(?:the\s+)?\b{name}\b(?:\s+(?:project|team|maintainers|community))?"
    aux = r"(?:(?:has|have|had|is|are|was|were|now|already|officially)\s+)*"
    shapes = [
        rf"{proj}\s+{aux}{_CLAIM_VERBS}\b",
        rf"\b{_PASSIVE_VERBS}\s+(?:by|in|within|inside)\s+{proj}",
        rf"\b{name}['’]s\s+(?:[\w-]+\s+){{0,3}}?{_ATTRIBUTED_NOUNS}\b",
        rf"\b{name}(?:-native)?\s+(?:evidence\s+contract\s+)?profiles?\b",
    ]
    return re.compile("|".join(f"(?:{s})" for s in shapes), re.IGNORECASE)


CLAIM_PATTERN = _claim_pattern(REFERENCE_PROJECTS)

_NEGATION = re.compile(r"\b(?:not|never|no|nor|neither|none|nothing|nobody|without)\b|n['’]t\b", re.IGNORECASE)
_SENTENCE_END = re.compile(r"[.!?](?:\s|$)|\n\s*\n")


def _claim_offenders(text: str, pattern: re.Pattern[str] = CLAIM_PATTERN) -> list[tuple[int, str]]:
    """(line, matched text) for every adoption claim in *text* that is not negated.

    A claim is negated (and passes) when a negation word appears earlier in the
    same sentence, which is the shape of the disclaimer "not adopted, endorsed,
    or used by the X project". A negation AFTER the claim does not exempt it.
    """
    out: list[tuple[int, str]] = []
    for m in pattern.finditer(text):
        window_start = max(0, m.start() - 200)
        prefix = text[window_start:m.start()]
        ends = list(_SENTENCE_END.finditer(prefix))
        sentence = prefix[ends[-1].end():] if ends else prefix
        if _NEGATION.search(sentence):
            continue
        line = text.count("\n", 0, m.start()) + 1
        out.append((line, " ".join(m.group(0).split())))
    return out


def scan_claims(root: Path, reveal: bool | None = None) -> list[str]:
    """Adoption-claim offenders across the tracked tree (see module docstring)."""
    if reveal is None:
        reveal = _reveal_matches()
    tracked = _git_tracked_files(root)
    candidates: list[Path] = tracked if tracked is not None else sorted(root.rglob("*"))
    offenders: list[str] = []
    for path in candidates:
        path = Path(path)
        if path.suffix.lower() not in CLAIM_SUFFIXES or ".git/" in str(path):
            continue
        rel = path.relative_to(root)
        if rel.as_posix() in CLAIM_SELF_PATHS:
            continue
        text = _read_regular_file(root, path)
        if text is None:
            continue
        text, echo = _split_source_echo(rel, text)
        claims = _claim_offenders(text)
        echo_line = text.count("\n") + 1
        claims += [(echo_line, claim) for _, claim in _claim_offenders(echo)]
        for line, claim in claims:
            if reveal:
                offenders.append(f"{rel}:{line}: adoption claim about a reference project: {claim!r}")
            else:
                offenders.append(f"{rel}:{line}: adoption claim about a reference project (redacted)")
    return offenders


def _load_config() -> tuple[re.Pattern[str], tuple[str, ...]]:
    raw = os.environ.get("NEUTRALITY_TERMS", "").strip()
    if not raw:
        print(
            "error: NEUTRALITY_TERMS secret is empty or unset. The neutrality "
            "gate is fail-closed — configure the repository secret. (On fork PRs "
            "secrets are withheld by design; run this gate on same-repo PRs.)",
            file=sys.stderr,
        )
        raise SystemExit(2)
    try:
        cfg = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"error: NEUTRALITY_TERMS is not valid JSON: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if isinstance(cfg, str):
        # A double-encoded secret (a JSON string whose text is the object) is
        # refused, not unwrapped: the gate is fail-closed, so a mis-set secret
        # stops the run instead of being guessed at.
        print(
            "error: NEUTRALITY_TERMS must be a JSON object, not a JSON string. "
            "The secret looks double-encoded: re-set it to the raw object, "
            'e.g. {"substring": ["..."]}.',
            file=sys.stderr,
        )
        raise SystemExit(2)
    if not isinstance(cfg, dict):
        print(
            f"error: NEUTRALITY_TERMS must decode to a JSON object, got {type(cfg).__name__}.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    substring = tuple(cfg.get("substring", ()))
    word = tuple(cfg.get("word", ()))
    allow = tuple(p.lower() for p in cfg.get("allow_phrases", ()))
    if not substring and not word:
        print("error: NEUTRALITY_TERMS carries no terms.", file=sys.stderr)
        raise SystemExit(2)
    parts = [re.escape(t) for t in substring]
    parts += [r"\b" + re.escape(t) + r"\b" for t in word]
    return re.compile("|".join(parts), re.IGNORECASE), allow


def _line_offenders(line: str, pattern: re.Pattern[str], allow: tuple[str, ...]) -> list[str]:
    """Return reserved-vocabulary hits in *line* that are NOT inside an allow-phrase span.

    Each allow-phrase match creates a character span [start, end) over the
    lowercased line.  A vocabulary hit is exempt only when its entire span falls
    inside one of those allow-phrase spans.  Two occurrences of the same term on
    one line are therefore handled correctly: one inside a phrase → exempt, one
    outside → flagged.
    """
    line_lower = line.lower()

    # Collect all allow-phrase spans (case-insensitive, over lowercased line).
    allow_spans: list[tuple[int, int]] = []
    for phrase in allow:
        start = 0
        while True:
            pos = line_lower.find(phrase, start)
            if pos < 0:
                break
            allow_spans.append((pos, pos + len(phrase)))
            start = pos + 1  # allow overlapping phrase matches

    hits: list[str] = []
    for m in pattern.finditer(line):
        ms, me = m.start(), m.end()
        # Exempt only if this hit's span is fully contained within an allow span.
        if any(s <= ms and me <= e for s, e in allow_spans):
            continue
        hits.append(m.group(0))
    return hits


_ECHO_OPEN = "<!-- ##markdown-source:\n"
#: The gzip header kramdown-rfc writes: no flags, so no name or comment field.
_ECHO_HEADER = bytes.fromhex("1f8b0800000000000003")
_ECHO_MAX_DECODED = 4 * 1024 * 1024


def _decode_echo(body: str) -> str | None:
    """The text *body* encodes when it is exactly one source echo, else ``None``."""
    try:
        raw = base64.b64decode("".join(body.split()), validate=True)
        if not raw.startswith(_ECHO_HEADER):
            return None
        member = zlib.decompressobj(wbits=31)
        out = member.decompress(raw, _ECHO_MAX_DECODED + 1)
        if not member.eof or member.unused_data or len(out) > _ECHO_MAX_DECODED:
            return None
        return out.decode("utf-8")
    except (ValueError, zlib.error):
        return None


def _split_source_echo(rel: Path, text: str) -> tuple[str, str]:
    """``(text to scan as written, decoded source echo or "")``.

    kramdown-rfc ends a draft's XML with the draft's markdown source, gzip and
    base64 encoded, in a comment just before ``</rfc>``. The base64 can spell a
    reserved substring by chance, so that one comment is scanned as what it
    decodes to. Everything else is scanned as written.
    """
    as_written = (text, "")
    if rel.parts[:1] != ("spec",) or not rel.name.startswith("draft-") or rel.suffix != ".xml":
        return as_written
    tail = text.rstrip()
    if not tail.endswith("</rfc>"):
        return as_written
    tail = tail.removesuffix("</rfc>").rstrip()
    start = tail.rfind(_ECHO_OPEN)
    if start < 0 or not tail.endswith("-->"):
        return as_written
    decoded = _decode_echo(tail[start + len(_ECHO_OPEN) : -len("-->")])
    if decoded is None:
        return as_written
    return text[:start], decoded


def _git_tracked_files(root: Path) -> list[Path] | None:
    """Every tracked path, exactly. ``-z`` separates names with NUL and never
    quotes them: without it, a name holding a non-ASCII character, a newline
    or a quote comes back quoted, names no file, and would be skipped."""
    r = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [root / os.fsdecode(f) for f in r.stdout.split(b"\0") if f]


def _read_regular_file(root: Path, path: Path, errors: str = "replace") -> str | None:
    """The text of *path* when it is safe to read, else ``None``.

    Safe means: no component from *root* down to *path* is a symbolic link, the
    resolved path is inside the resolved *root*, and it is a regular file. The
    file is opened without following a link at its last component, and checked
    again after opening, so a link swapped in after the checks is not followed
    either. *errors* is the UTF-8 decoding mode: the content scans replace bad
    bytes; ``"strict"`` returns ``None`` for a file that is not UTF-8.
    """
    try:
        rel = path.relative_to(root)
    except ValueError:
        return None
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            return None
    try:
        if not path.resolve().is_relative_to(root.resolve()):
            return None
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read().decode("utf-8", errors=errors)
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _reveal_matches() -> bool:
    """Whether matched terms may be printed verbatim.

    Redaction is the DEFAULT, and the caller must opt in. The reserved list is
    withheld from this repository precisely so that it is not public; echoing a
    matched term back into a build log republishes the very thing the gate
    exists to protect. A scan that ever ran on a fork's content would be
    reachable by an outsider, so on an untrusted run an outsider could recover the list one term
    at a time by submitting a wordlist and reading the output. Actions' log
    masking does not help here: it masks the whole ``NEUTRALITY_TERMS`` JSON
    payload, not the individual terms this script parses out and re-emits.

    Redaction of the term alone is not sufficient. ``path:line`` on a fork run
    describes content the SUBMITTER wrote, so a stranger can submit one candidate
    per line and read the reserved list out of the line numbers in the public log
    — a faster oracle than the per-term one it replaced. So an untrusted run emits
    the verdict and NOTHING that varies with the input: no path, no line, no count.
    That leaves one bit per pull request, which is irreducible for any gate that
    reports a verdict to an untrusted contributor, and is visible to a human each
    time.

    The same holds for a trusted run: its Actions log is public too, so CI never
    opts in. The workflow pins ``NEUTRALITY_REVEAL`` to ``"false"`` on every
    event, and the self-test checks that pin. Under GitHub Actions
    (``GITHUB_ACTIONS=true``) the opt-in is refused outright as well: a pull
    request runs its own copy of the workflow but the base commit's scanner,
    and the self-test reads the base commit's workflow, so a pull request that
    changed the pin back would otherwise print terms in its own run. The only
    intended opt-in is a maintainer's local run, with the term list supplied
    locally.

    This function is the whole output boundary: ``NEUTRALITY_REVEAL`` is the
    local opt-in, and the ``GITHUB_ACTIONS`` refusal keeps it off in CI. The
    variable reads as a convenience toggle and is not one.
    """
    if os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true":
        return False
    return os.environ.get("NEUTRALITY_REVEAL", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def scan(
    root: Path,
    pattern: re.Pattern[str],
    allow: tuple[str, ...],
    reveal: bool | None = None,
    pages: set[Path] | None = None,
) -> list[str]:
    """Reserved-vocabulary hits. *pages*, when given, collects the page files (relative
    to *root*) that were read and hold text."""
    if reveal is None:
        reveal = _reveal_matches()
    tracked = _git_tracked_files(root)
    if tracked is None and pages is not None:
        # The walk used without git reads untracked files, which could stand in for a
        # page folder's text.
        print("error: git ls-files failed; --page-dir counts tracked files only.", file=sys.stderr)
        raise SystemExit(2)
    candidates: list[Path] = tracked if tracked is not None else sorted(root.rglob("*"))
    offenders: list[str] = []
    for path in candidates:
        path = Path(path)
        if path.suffix.lower() not in SCAN_SUFFIXES or ".git/" in str(path):
            continue
        text = _read_regular_file(root, path)
        if text is None:
            continue
        if pages is not None and path.suffix.lower() in PAGE_SUFFIXES and text.strip():
            pages.add(path.relative_to(root))
        text, echo = _split_source_echo(path.relative_to(root), text)
        lines = list(enumerate(text.splitlines(), 1))
        # Hits in the decoded echo are reported at the comment's line.
        echo_line = text.count("\n") + 1
        lines += [(echo_line, line) for line in echo.splitlines()]
        for i, line in lines:
            hits = _line_offenders(line, pattern, allow)
            if not hits:
                continue
            rel = path.relative_to(root)
            if reveal:
                offenders.extend(f"{rel}:{i}: {tok!r}" for tok in hits)
            else:
                n = len(hits)
                offenders.append(
                    f"{rel}:{i}: {n} reserved term{'' if n == 1 else 's'} (redacted)"
                )
    return offenders


# ---------------------------------------------------------------------------
# Dependency allowlist (--deps): public rule, no secret involved.
# ---------------------------------------------------------------------------

#: The organization whose repositories this check confines.
DEPS_ORG = "action-state-group"
#: The allowlist, relative to a scanned tree (the head) and next to this
#: scanner (the base; in CI the trusted base checkout).
DEPS_ALLOWLIST_REL = ".github/neutrality-dependencies.json"
DEPS_BASE_ALLOWLIST = Path(__file__).resolve().parent / "neutrality-dependencies.json"
DEPS_ECOSYSTEMS = ("cargo", "go", "npm", "pypi")
#: Ecosystems whose manifests can rename a package (Cargo `package =`, npm `npm:`).
DEPS_ALIAS_ECOSYSTEMS = ("cargo", "npm")
#: The manifests read, by file name, and the ecosystem each declares for.
DEPS_MANIFESTS = {
    "Cargo.toml": "cargo",
    "go.mod": "go",
    "package.json": "npm",
    "pyproject.toml": "pypi",
}
#: The workflow lines that run this check: the trusted base checkout's scanner
#: over the pull request (or pushed) tree, and the head's own scanner on the one
#: pull request whose base has no allowlist yet. Neither step has a secret.
DEPS_RUN_LINE = 'run: python .github/neutrality_scan.py --deps "$SCAN_ROOT"'
DEPS_BOOTSTRAP_RUN_LINE = "run: python pr/.github/neutrality_scan.py --deps pr"

_DEPS_REPO_RE = re.compile(r"[A-Za-z0-9._-]+\Z")
#: scp-like SSH form, `user@host:path`, which urlsplit does not parse.
_DEPS_SCP_RE = re.compile(r"[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):(?!//)(.*)\Z")
#: npm's GitHub shorthands: `github:org/repo` and a bare `org/repo`.
_DEPS_NPM_SHORT_RE = re.compile(
    r"(?:github:)?" + re.escape(DEPS_ORG) + r"/([A-Za-z0-9._-]+)(?:[#/]|\Z)", re.IGNORECASE
)
#: A Go module path in the organization; group 1 is the repository.
_DEPS_GO_RE = re.compile(
    r"github\.com/" + re.escape(DEPS_ORG) + r"/([A-Za-z0-9._-]+)(?:/|\Z)", re.IGNORECASE
)
_DEPS_PEP508_NAME_RE = re.compile(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
#: Cargo's dependency tables (the underscore spellings are Cargo's legacy ones).
_CARGO_DEP_TABLES = (
    "dependencies", "dev-dependencies", "build-dependencies",
    "dev_dependencies", "build_dependencies",
)
_NPM_DEP_TABLES = (
    "dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
)


class DepsConfigError(Exception):
    """The allowlist or a manifest cannot be read or judged (exit 2)."""


def _deps_norm(eco: str, name: str) -> str:
    """The registry's own notion of the same name."""
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "cargo":
        return name.lower().replace("_", "-")
    return name.lower()


def _deps_strip_git(repo: str) -> str:
    return repo[:-4] if repo.lower().endswith(".git") else repo


def _deps_url_repo(url: object) -> str | None:
    """The organization repository a source URL names, else ``None``.

    The host must be github.com or one of its subdomains (api, codeload), read
    from the parsed URL, so a GitHub URL inside another host's query or a host
    that merely ends in github.com does not count; a port is allowed. The path
    is ``/<org>/<repo>...`` or the archive API's ``/repos/<org>/<repo>...``.
    """
    if not isinstance(url, str):
        return None
    url = url.strip()
    scp = _DEPS_SCP_RE.match(url)
    if scp:
        host, path = scp.group(1), scp.group(2)
    else:
        try:
            parts = urllib.parse.urlsplit(url)
            host, path = parts.hostname or "", parts.path
        except ValueError:
            return None
    host = host.lower()
    if host != "github.com" and not host.endswith(".github.com"):
        return None
    segs = [urllib.parse.unquote(seg) for seg in path.split("/") if seg]
    if segs[:1] == ["repos"]:
        segs = segs[1:]
    if len(segs) < 2 or segs[0].lower() != DEPS_ORG or not _DEPS_REPO_RE.match(segs[1]):
        return None
    return _deps_strip_git(segs[1])


def _deps_read(root: Path, path: Path, what: str) -> str:
    """*path*'s text, read as ``_read_regular_file`` does but decoded strictly.

    A missing, linked or outside file, or one that is not valid UTF-8, is a
    configuration error: an unread manifest or allowlist must never pass.
    """
    text = _read_regular_file(root, path, errors="strict")
    if text is None:
        raise DepsConfigError(f"{what} {path} is missing, not a regular file inside the tree, or not UTF-8")
    return text


def _deps_json(text: str, what: str) -> object:
    def no_duplicates(pairs: list[tuple[str, object]]) -> dict:
        keys = [k for k, _ in pairs]
        dup = sorted({k for k in keys if keys.count(k) > 1})
        if dup:
            raise DepsConfigError(f"{what}: duplicate JSON key {dup[0]!r}")
        return dict(pairs)

    try:
        return json.loads(text, object_pairs_hook=no_duplicates)
    except json.JSONDecodeError as exc:
        raise DepsConfigError(f"{what}: not valid JSON: {exc}") from None


class DepsAllowlist:
    """A parsed ``neutrality-dependencies.json``: names are normalized per ecosystem."""

    def __init__(self, repositories: frozenset[str], packages: dict[str, dict[str, str]],
                 aliases: dict[str, dict[str, str]]):
        self.repositories = repositories
        self.packages = packages
        self.aliases = aliases

    @classmethod
    def parse(cls, text: str, label: str) -> "DepsAllowlist":
        data = _deps_json(text, label)
        if not isinstance(data, dict) or set(data) - {"_comment"} != {"repositories", "packages", "aliases"}:
            raise DepsConfigError(
                f"{label}: must be an object with exactly 'repositories', 'packages' and "
                f"'aliases' (and optionally '_comment')")
        repos = data["repositories"]
        if not isinstance(repos, list) or not all(
                isinstance(r, str) and _DEPS_REPO_RE.match(r) for r in repos):
            raise DepsConfigError(f"{label}: 'repositories' must be a list of repository names")
        if len({r.lower() for r in repos}) != len(repos):
            raise DepsConfigError(f"{label}: 'repositories' lists a repository twice")

        def table(key: str, ecos: tuple[str, ...], value_ok, what: str) -> dict[str, dict[str, str]]:
            raw = data[key]
            if not isinstance(raw, dict) or set(raw) != set(ecos):
                raise DepsConfigError(f"{label}: '{key}' must have exactly the keys {', '.join(ecos)}")
            out: dict[str, dict[str, str]] = {}
            for eco in ecos:
                if not isinstance(raw[eco], dict):
                    raise DepsConfigError(f"{label}: '{key}.{eco}' must be an object")
                norm: dict[str, str] = {}
                for name, value in raw[eco].items():
                    if not name.strip() or not isinstance(value, str) or not value_ok(eco, value):
                        raise DepsConfigError(f"{label}: '{key}.{eco}' entry {name!r} must map to {what}")
                    k = _deps_norm(eco, name)
                    if k in norm:
                        raise DepsConfigError(f"{label}: '{key}.{eco}' lists {name!r} twice (after normalization)")
                    norm[k] = value.lower() if key == "packages" else _deps_norm(eco, value)
                out[eco] = norm
            return out

        packages = table("packages", DEPS_ECOSYSTEMS,
                         lambda eco, v: bool(_DEPS_REPO_RE.match(v)), "a repository name")
        aliases = table("aliases", DEPS_ALIAS_ECOSYSTEMS,
                        lambda eco, v: _deps_norm(eco, v) in packages[eco],
                        "a package name listed in 'packages' of the same ecosystem")
        return cls(frozenset(r.lower() for r in repos), packages, aliases)


class _Dep:
    """One dependency declaration.

    *name* is the registry package name; *alias* is the local name a rename
    gives it (Cargo ``package =``, npm ``npm:``), else ``None``; *url_repo* is
    the organization repository its source URL or module path names, else
    ``None``.
    """

    def __init__(self, eco: str, where: str, label: str, name: str,
                 alias: str | None = None, url_repo: str | None = None):
        self.eco = eco
        self.where = where
        self.label = label
        self.name = _deps_norm(eco, name)
        self.alias = _deps_norm(eco, alias) if alias and _deps_norm(eco, alias) != self.name else None
        self.url_repo = url_repo.lower() if url_repo else None
        if eco == "go" and not self.url_repo:
            m = _DEPS_GO_RE.match(name)
            self.url_repo = m.group(1).lower() if m else None
        self.in_org_namespace = self.name.startswith(f"@{DEPS_ORG}/")
        # A [tool.uv.sources] entry: it resolves a name only where some
        # manifest declares it (a workspace root's sources apply to members).
        self.source_only = False


def _toml_loads(text: str, where: str) -> dict:
    try:
        import tomllib
    except ImportError:  # Python < 3.11
        raise DepsConfigError("--deps needs Python 3.11 or newer (tomllib)") from None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise DepsConfigError(f"{where}: not valid TOML: {exc}") from None


def _deps_get(owner: dict, key: str, kind: type, where: str, label: str):
    """``owner[key]`` when it is a *kind* (dict or list), an empty one when absent;
    any other shape is a configuration error, never a silent skip."""
    value = owner.get(key)
    if value is None:
        return kind()
    if not isinstance(value, kind):
        raise DepsConfigError(f"{where}: {label} must be a {'table' if kind is dict else 'list'}")
    return value


def _deps_cargo(text: str, where: str) -> list[_Dep]:
    doc = _toml_loads(text, where)
    tables: list[tuple[str, dict]] = []

    def collect(owner: object, prefix: str) -> None:
        if not isinstance(owner, dict):
            raise DepsConfigError(f"{where}: [{prefix.rstrip('.')}] must be a table")
        for key in _CARGO_DEP_TABLES:
            deps = _deps_get(owner, key, dict, where, f"[{prefix}{key}]")
            if deps:
                tables.append((f"{prefix}{key}", deps))

    collect(doc, "")
    for target, spec in _deps_get(doc, "target", dict, where, "[target]").items():
        collect(spec, f"target.{target}.")
    if "workspace" in doc:
        collect(doc["workspace"], "workspace.")
    for source, deps in _deps_get(doc, "patch", dict, where, "[patch]").items():
        if not isinstance(deps, dict):
            raise DepsConfigError(f"{where}: [patch.{source}] must be a table")
        tables.append((f"patch.{source}", deps))
    out: list[_Dep] = []
    for table, deps in tables:
        for key, spec in deps.items():
            name, alias, url = key, None, None
            if isinstance(spec, dict) and spec.get("workspace") is True:
                continue  # inherits [workspace.dependencies], checked where it is declared
            if isinstance(spec, dict):
                if isinstance(spec.get("package"), str):
                    name, alias = spec["package"], key
                url = spec.get("git")
            out.append(_Dep("cargo", where, f"[{table}] {key}", name, alias, _deps_url_repo(url)))
    # The deprecated [replace] table: keys are `name:version` package IDs.
    for key, spec in _deps_get(doc, "replace", dict, where, "[replace]").items():
        url = spec.get("git") if isinstance(spec, dict) else None
        out.append(_Dep("cargo", where, f"[replace] {key}", key.split(":", 1)[0], None, _deps_url_repo(url)))
    return out


def _deps_pyproject(text: str, where: str) -> list[_Dep]:
    return _deps_pyproject_doc(_toml_loads(text, where), where)


def _deps_pyproject_doc(doc: dict, where: str, deps_label: str = "[project] dependencies") -> list[_Dep]:
    def get(owner: dict, key: str, kind: type, label: str):
        return _deps_get(owner, key, kind, where, label)

    def lists(table: dict, label: str):
        for key, items in table.items():
            if not isinstance(items, list):
                raise DepsConfigError(f"{where}: {label} {key} must be a list")
            yield key, items

    reqs: list[tuple[str, object]] = []
    project = get(doc, "project", dict, "[project]")
    for req in get(project, "dependencies", list, deps_label):
        reqs.append((deps_label, req))
    for extra, items in lists(get(project, "optional-dependencies", dict, "[project.optional-dependencies]"),
                              "[project.optional-dependencies]"):
        reqs.extend((f"[project.optional-dependencies] {extra}", req) for req in items)
    for group, items in lists(get(doc, "dependency-groups", dict, "[dependency-groups]"), "[dependency-groups]"):
        reqs.extend((f"[dependency-groups] {group}", req) for req in items)
    for req in get(get(doc, "build-system", dict, "[build-system]"), "requires", list, "[build-system] requires"):
        reqs.append(("[build-system] requires", req))
    out: list[_Dep] = []
    for label, req in reqs:
        if (label.startswith("[dependency-groups]") and isinstance(req, dict)
                and set(req) == {"include-group"} and isinstance(req["include-group"], str)):
            continue  # {include-group = "..."} names another group, not a package
        if not isinstance(req, str):
            raise DepsConfigError(f"{where}: {label}: a requirement must be a string")
        m = _DEPS_PEP508_NAME_RE.match(req)
        if not m:
            raise DepsConfigError(f"{where}: {label}: cannot read requirement {req!r}")
        spec = req[m.end():].split(";", 1)[0]
        url = spec.split("@", 1)[1] if "@" in spec else None
        out.append(_Dep("pypi", where, f"{label} {m.group(1)}", m.group(1), None, _deps_url_repo(url)))
    # Tables that give a name its source: uv's sources, which apply to a name
    # declared anywhere in the tree (deps_declarations drops the rest),
    # and Poetry's dependency tables, which declare. A value is a version
    # string, a table with a git or url key, or a list of tables (per marker).
    tool = get(doc, "tool", dict, "[tool]")
    poetry = get(tool, "poetry", dict, "[tool.poetry]")
    tables = [("[tool.uv.sources]", get(get(tool, "uv", dict, "[tool.uv]"), "sources", dict, "[tool.uv.sources]"), True),
              ("[tool.poetry.dependencies]", get(poetry, "dependencies", dict, "[tool.poetry.dependencies]"), False),
              ("[tool.poetry.dev-dependencies]", get(poetry, "dev-dependencies", dict, "[tool.poetry.dev-dependencies]"), False)]
    for group, spec in get(poetry, "group", dict, "[tool.poetry.group]").items():
        if not isinstance(spec, dict):
            raise DepsConfigError(f"{where}: [tool.poetry.group.{group}] must be a table")
        label = f"[tool.poetry.group.{group}.dependencies]"
        tables.append((label, get(spec, "dependencies", dict, label), False))
    for label, table, sources_only in tables:
        for name, spec in table.items():
            if label.startswith("[tool.poetry") and name.lower() == "python":
                continue  # the interpreter constraint, not a package
            for entry in spec if isinstance(spec, list) else [spec]:
                url = None
                if isinstance(entry, dict):
                    url = entry.get("git") or entry.get("url")
                dep = _Dep("pypi", where, f"{label} {name}", name, None, _deps_url_repo(url))
                dep.source_only = sources_only
                out.append(dep)
    return out


def _deps_npm_target(spec: str) -> str:
    """The package an ``npm:<name>[@<range>]`` spec names."""
    target = spec[4:]
    at = target.rfind("@")
    return target[:at] if at > 0 else target


def _deps_npm_spec_repo(spec: str) -> str | None:
    repo = _deps_url_repo(spec)
    if repo:
        return repo
    m = _DEPS_NPM_SHORT_RE.match(spec.strip())
    return _deps_strip_git(m.group(1)) if m else None


def _deps_package_json(text: str, where: str) -> list[_Dep]:
    doc = _deps_json(text, where)
    if not isinstance(doc, dict):
        raise DepsConfigError(f"{where}: not a JSON object")
    out: list[_Dep] = []

    def add(label: str, key: str, spec: object, renames: bool) -> None:
        if isinstance(spec, str) and spec.startswith("npm:"):
            target = _deps_npm_target(spec)
            # In a dependency table the key is the local alias; in overrides
            # it is the package being replaced, so the target stands alone.
            out.append(_Dep("npm", where, label, target, key if renames else None))
        else:
            repo = _deps_npm_spec_repo(spec) if isinstance(spec, str) else None
            out.append(_Dep("npm", where, label, key, None, repo))

    for table in _NPM_DEP_TABLES:
        deps = doc.get(table)
        if deps is not None and not isinstance(deps, dict):
            raise DepsConfigError(f"{where}: '{table}' must be an object")
        if isinstance(deps, dict):
            for name, spec in deps.items():
                add(f"{table} {name}", name, spec, renames=True)
    # bundleDependencies only names keys declared above; it adds no declaration.

    def overrides(node: dict, path: str) -> None:
        for key, value in node.items():
            if key == ".":
                continue
            at = key.rfind("@")
            name = key[:at] if at > 0 else key
            label = f"overrides {path}{key}"
            if isinstance(value, dict):
                if "." in value:
                    add(label, name, value["."], renames=False)
                overrides(value, f"{path}{key} > ")
            else:
                add(label, name, value, renames=False)

    if isinstance(doc.get("overrides"), dict):
        overrides(doc["overrides"], "")
    return out


def _deps_go_path(token: str) -> str:
    """A go.mod module path token, a double-quoted one decoded as Go does
    (its escapes are a subset of Python's string literal escapes)."""
    if len(token) >= 2 and token[0] == token[-1] == '"':
        try:
            value = ast.literal_eval(token)
        except (ValueError, SyntaxError):
            raise DepsConfigError(f"cannot decode go.mod string {token!r}") from None
        if not isinstance(value, str):
            raise DepsConfigError(f"cannot decode go.mod string {token!r}")
        return value
    return token


def _deps_go_mod(text: str, where: str) -> list[_Dep]:
    out: list[_Dep] = []
    block: str | None = None
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block:
            if line == ")":
                block = None
                continue
            directive, body = block, line
        else:
            parts = line.split(None, 1)
            if parts[0] not in ("require", "replace") or len(parts) == 1:
                continue  # module, go, toolchain, exclude, retract: not dependencies
            if parts[1].strip() == "(":
                block = parts[0]
                continue
            directive, body = parts[0], parts[1]
        if directive == "require":
            path = _deps_go_path(body.split()[0])
            out.append(_Dep("go", where, f"require {path}", path))
            continue
        # replace OLD [v] => NEW [v]: two module identities, judged apart.
        left, _, right = body.partition("=>")
        for side, word in (("replace", left.split()[:1]), ("replace =>", right.split()[:1])):
            path = _deps_go_path(word[0]) if word else ""
            if path and not path.startswith(("./", "../", "/")):  # not a local directory
                out.append(_Dep("go", where, f"{side} {path}", path))
    return out


#: An inline script metadata block (PEP 723), as the specification's own regex.
_DEPS_PEP723_RE = re.compile(
    r"(?m)^# /// (?P<type>[a-zA-Z0-9-]+)$\s(?P<content>(^#(| .*)$\s)+)^# ///$"
)


def _deps_pep723(text: str, where: str) -> list[_Dep]:
    """The ``dependencies`` of a Python file's ``# /// script`` block (PEP 723)."""
    out: list[_Dep] = []
    for m in _DEPS_PEP723_RE.finditer(text.replace("\r\n", "\n")):
        if m.group("type") != "script":
            continue
        body = "".join(line[2:] if line.startswith("# ") else line[1:]
                       for line in m.group("content").splitlines(keepends=True))
        doc = _toml_loads(body, where)
        pyproject = {"project": {"dependencies": _deps_get(doc, "dependencies", list, where, "[script] dependencies")},
                     "tool": _deps_get(doc, "tool", dict, where, "[script] tool")}
        out.extend(_deps_pyproject_doc(pyproject, where, "[script] dependencies"))
    return out


_DEPS_PARSERS = {
    "cargo": _deps_cargo,
    "go": _deps_go_mod,
    "npm": _deps_package_json,
    "pypi": _deps_pyproject,
}


def deps_declarations(root: Path) -> list[_Dep]:
    """Every dependency declaration in the tracked manifests under *root*, and
    in the inline script metadata (PEP 723) of its tracked Python files."""
    tracked = _git_tracked_files(root)
    if tracked is None:
        if (root / ".git").exists():
            raise DepsConfigError(f"git ls-files failed in {root}; refusing a partial scan")
        tracked = sorted(root.rglob("*"))  # a plain directory, as in the self-test
    out: list[_Dep] = []
    for path in tracked:
        path = Path(path)
        eco = DEPS_MANIFESTS.get(path.name)
        if ".git" in path.relative_to(root).parts:
            continue
        where = path.relative_to(root).as_posix()
        if eco is not None:
            parse, text = _DEPS_PARSERS[eco], _deps_read(root, path, "manifest")
        elif path.suffix == ".py" and not path.is_symlink() and path.is_file():
            text = _read_regular_file(root, path)
            if text is None or "# /// script" not in text:  # any line ending
                continue
            parse, text = _deps_pep723, _deps_read(root, path, "script")
        else:
            continue
        try:
            out.extend(parse(text, where))
        except (AttributeError, TypeError, ValueError) as exc:
            raise DepsConfigError(f"{where}: a dependency section has an unexpected shape ({exc})") from None
    declared = {d.name for d in out if d.eco == "pypi" and not d.source_only}
    return [d for d in out if not d.source_only or d.name in declared]


def _deps_oneline(text: str) -> str:
    """*text* made inert in a GitHub Actions log: control characters escaped,
    so a path or key from the scanned tree cannot start a new line, and the
    runner's command prefixes broken up."""
    text = "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)
    # The runner also reads `::cmd` after leading space and the legacy `##[cmd]`
    # anywhere on a line; break both up.
    return text.replace("::", ": :").replace("##[", "## [")


def deps_problems(deps: list[_Dep], base: DepsAllowlist, head: DepsAllowlist) -> list[str]:
    """Why each organization dependency in *deps* is not allowed; empty when all are.

    A declaration is an organization dependency when its source URL, Go module
    path or npm scope names the organization, or its package name is in the
    base or the head map: the union, so a head that drops a mapping cannot turn
    a used name into a third-party one. It passes only when the base and the
    head both map its package name to the same repository, both map its alias
    (if renamed) to that package, and both list that repository. The base keeps
    a pull request from allowing its own new dependency or name; the head keeps
    an allowlist change from dropping or re-pointing an entry still in use.
    """
    problems: list[str] = []
    sides = (("base", base), ("head", head))
    for dep in deps:
        owned = any(dep.name in a.packages[dep.eco] for _, a in sides)
        if not (dep.url_repo or dep.in_org_namespace or owned):
            continue  # third-party
        reasons: list[str] = []
        repos: set[str] = {dep.url_repo} if dep.url_repo else set()
        for side, a in sides:
            repo = a.packages[dep.eco].get(dep.name)
            if repo is None:
                reasons.append(f"package {dep.name!r} is not in packages.{dep.eco} of the {side} allowlist")
            else:
                repos.add(repo)
            if dep.alias is not None and a.aliases.get(dep.eco, {}).get(dep.alias) != dep.name:
                reasons.append(f"alias {dep.alias!r} for {dep.name!r} is not in aliases.{dep.eco} of the {side} allowlist")
        if len(repos) > 1:
            reasons.append(f"the allowlists and its source name different repositories: {', '.join(sorted(repos))}")
        for repo in sorted(repos):
            for side, a in sides:
                if repo not in a.repositories:
                    reasons.append(f"repository {repo!r} is not in 'repositories' of the {side} allowlist")
        if reasons:
            problems.append(_deps_oneline(f"{dep.where}: {dep.label}: " + "; ".join(reasons)))
    return problems


def run_deps(root: Path, base_path: Path) -> int:
    """The --deps check: 0 pass, 1 a dependency not allowed, 2 misconfiguration."""
    try:
        if not root.is_dir():
            raise DepsConfigError(f"scan root {str(root)!r} is not a directory")
        base_path = base_path.absolute()
        base = DepsAllowlist.parse(_deps_read(base_path.parent, base_path, "base allowlist"),
                                   f"base allowlist {base_path}")
        head_path = root / DEPS_ALLOWLIST_REL
        head = DepsAllowlist.parse(_deps_read(root, head_path, "head allowlist"),
                                   f"head allowlist {head_path}")
        problems = deps_problems(deps_declarations(root), base, head)
    except DepsConfigError as exc:
        print(f"dependency allowlist: error: {_deps_oneline(str(exc))}", file=sys.stderr)
        return 2
    if problems:
        print(f"dependency allowlist: {len(problems)} {DEPS_ORG} "
              f"dependenc{'y is' if len(problems) == 1 else 'ies are'} not allowed:")
        for p in problems:
            print(f"  {p}")
        print(f"\nAdd the repository and every name to {DEPS_ALLOWLIST_REL} in a separate pull "
              "request first: a pull request is checked against its base branch's allowlist too.")
        return 1
    print(f"OK: every {DEPS_ORG} dependency is in the allowlist.")
    return 0


#: The one workflow line that runs the scan: the trusted base checkout's copy of
#: this scanner (at the workspace root) over the scan root.
SCAN_RUN_LINE = 'run: python .github/neutrality_scan.py "$SCAN_ROOT"'
#: The self-test step's line, the only other line allowed to name this scanner.
SELF_TEST_RUN_LINE = "run: python .github/neutrality_scan.py --self-test"


#: A block-mapping key line: optional sequence dash, a plain key, a colon
#: ending the key, then the inline value (empty when the value is nested
#: below). A key that starts like a quoted, flow, block, anchor, alias or tag
#: node is not taken for a key, so such a line counts as scalar text.
_KEY_LINE_RE = re.compile(
    r"(\s*(?:-\s+)?)([^\s#\"'\[\]{}|>&*!%@`?-][^\n]*?):(?=\s|$)\s*(.*)$"
)
#: A block-sequence item line: the dash, then the item's inline content.
_SEQ_ITEM_RE = re.compile(r"\s*-(?:\s+(.*))?$")
#: Item content this check can judge: none, a comment, a block scalar
#: indicator or a plain scalar. A quoted, flow, anchor, alias, tag or complex
#: node is not (a plain key after the dash is a key line instead).
_PLAIN_ITEM_RE = re.compile(r"\s*-(?:\s+(?:$|#|[|>]|[^\s\"'\[\]{}&*!%@`?|>-]).*)?$")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _scalar_content_lines(lines: list[str]) -> set[int]:
    """Indexes of lines that are part of a scalar value, not YAML structure.

    A key with an inline value (``run: |``, ``run: 'cat <<X``, a plain scalar)
    can own no nested mapping, so every following line indented deeper than
    that key, blank lines included, belongs to its value: a block script, a
    heredoc or a quoted or plain continuation. Text there may look like steps,
    ``env:`` pins or ``run:`` keys, and must never be taken for them.
    """
    content: set[int] = set()
    opener_col: int | None = None

    def code(j: int) -> bool:
        return bool(lines[j].strip()) and not lines[j].lstrip().startswith("#")

    for j, line in enumerate(lines):
        if opener_col is not None:
            if not line.strip() or _indent(line) > opener_col:
                content.add(j)
                continue
            opener_col = None
        if not code(j):
            continue
        m = _KEY_LINE_RE.match(line)
        if m:
            value = m.group(3)
            if value and not value.startswith("#"):
                opener_col = len(m.group(1))
                continue
            # No inline value: the nested node is a mapping or a sequence only
            # when its first line is a plain key or a `- ` item. Anything else
            # (`|` or `>` on the next line, a quoted, plain or flow scalar)
            # is a scalar, and every deeper line belongs to it.
            nxt = next((k for k in range(j + 1, len(lines)) if code(k)), None)
            if (nxt is not None and _indent(lines[nxt]) > len(m.group(1))
                    and not _KEY_LINE_RE.match(lines[nxt])
                    and not _SEQ_ITEM_RE.match(lines[nxt])):
                opener_col = len(m.group(1))
            continue
        item = _SEQ_ITEM_RE.match(line)
        if item and item.group(1) and not item.group(1).startswith("#"):
            # A sequence item that is itself a scalar (`- |`, `- text`).
            opener_col = _indent(line)
    return content


def _check_workflow_reveal_pin(workflow: Path) -> list[str]:
    """Problems with the reveal pin in *workflow*; empty when it is correct.

    Correct means: ``NEUTRALITY_REVEAL`` appears exactly once in the file, with
    the literal value ``"false"``, as a key of the block ``env:`` mapping of the
    one step whose ``run:`` invokes this scanner over content. A line scan rather
    than a YAML parse, since the CI job installs no YAML library; requiring the
    key inside that step's block ``env:`` keeps a pin under another step or an
    inline mapping from passing.
    """
    try:
        lines = workflow.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [f"workflow-pin check: cannot read {workflow}: {exc}"]

    content = _scalar_content_lines(lines)

    def mention(j: int) -> bool:
        return bool(lines[j].strip()) and not lines[j].lstrip().startswith("#")

    def code(j: int) -> bool:
        return mention(j) and j not in content

    # Fail closed on any YAML this line scan cannot judge: every structural
    # line, outside scalar text, must be a plain key or a sequence item. A
    # quoted, flow, anchor, alias, tag or complex key, a directive or a
    # document marker is refused rather than guessed at, so scalar text can
    # never pass for a step, an env: pin or a run: key.
    for j in range(len(lines)):
        if code(j) and not (_KEY_LINE_RE.match(lines[j]) or _PLAIN_ITEM_RE.match(lines[j])):
            return [(f"workflow-pin check: line {j + 1} of {workflow.name} is not a "
                     f"plain key or sequence item; this check accepts no other YAML form")]

    def bare(j: int) -> str:
        s = lines[j].strip()
        return s[2:].lstrip() if s.startswith("- ") else s

    key_lines = [i for i, line in enumerate(lines)
                 if re.match(r"\s*NEUTRALITY_REVEAL\s*:", line)]
    if len(key_lines) != 1:
        return [(f"workflow-pin check: expected NEUTRALITY_REVEAL exactly once in "
                 f"{workflow.name}, found {len(key_lines)}")]
    idx = key_lines[0]
    if idx in content:
        return ["workflow-pin check: NEUTRALITY_REVEAL is inside a scalar value, not a mapping key"]
    key_indent = len(lines[idx]) - len(lines[idx].lstrip())
    value = lines[idx].split(":", 1)[1].split(" #", 1)[0].strip()
    if value != '"false"':
        return [(f"workflow-pin check: NEUTRALITY_REVEAL must be the literal "
                 f'"false", found {value!r}')]
    # Walk up to the owning mapping: the nearest shallower line must be the
    # step's block `env:`, and the nearest line above it that is shallower or
    # opens a sequence item must open the scan step.
    env_idx = next((j for j in range(idx - 1, -1, -1)
                    if code(j) and _indent(lines[j]) < key_indent), None)
    if env_idx is None or lines[env_idx].strip() != "env:":
        return ["workflow-pin check: NEUTRALITY_REVEAL is not under a block env: mapping"]
    env_indent = _indent(lines[env_idx])
    step_idx = next((j for j in range(env_idx - 1, -1, -1) if code(j)
                     and (_indent(lines[j]) < env_indent
                          or lines[j].lstrip().startswith("- "))), None)
    if step_idx is None or not lines[step_idx].lstrip().startswith("- "):
        return ["workflow-pin check: NEUTRALITY_REVEAL is not in the env: of a step"]
    step_indent = _indent(lines[step_idx])
    step_end = next((j for j in range(step_idx + 1, len(lines)) if code(j)
                     and _indent(lines[j]) <= step_indent), len(lines))
    # Every non-comment line that names this scanner, other than the exact
    # self-test and dependency-check lines (which read no term list), counts as a scan, wherever it sits (a block `run: |`
    # script included). There must be exactly one, it must be exactly
    # SCAN_RUN_LINE, and it must be the pinned step's own `run:` key, at the
    # same indent as its `env:`, not text inside a scalar value, and with no
    # continuation line folding more shell into the same value.
    scan_runs = [j for j in range(len(lines)) if mention(j)
                 and "neutrality_scan.py" in lines[j]
                 and bare(j) not in (SELF_TEST_RUN_LINE, DEPS_RUN_LINE, DEPS_BOOTSTRAP_RUN_LINE)]
    for j in range(len(lines)):
        if mention(j) and bare(j) in (DEPS_RUN_LINE, DEPS_BOOTSTRAP_RUN_LINE):
            nxt = next((k for k in range(j + 1, len(lines)) if mention(k)), None)
            if j in content or (nxt is not None and _indent(lines[nxt]) > _indent(lines[j])):
                return [(f"workflow-pin check: line {j + 1} must be a run: key of its own, "
                         f"with no continuation: {bare(j)!r}")]
    if len(scan_runs) != 1:
        return [(f"workflow-pin check: expected exactly one line that runs the "
                 f"scan, found {len(scan_runs)}")]
    scan_idx = scan_runs[0]
    if bare(scan_idx) != SCAN_RUN_LINE:
        return [(f"workflow-pin check: the scan must be exactly {SCAN_RUN_LINE!r}, "
                 f"found {bare(scan_idx)!r}")]
    if not (step_idx < scan_idx < step_end and scan_idx not in content
            and lines[scan_idx].strip() == SCAN_RUN_LINE
            and _indent(lines[scan_idx]) == env_indent):
        return [("workflow-pin check: NEUTRALITY_REVEAL is not in the env: of the "
                 "step that runs the scan")]
    after = next((j for j in range(scan_idx + 1, len(lines)) if mention(j)), None)
    if after is not None and _indent(lines[after]) > env_indent:
        return ["workflow-pin check: the scan's run: value continues past its line"]
    return []


def _deps_self_tests(errors: list[str]) -> None:
    """The --deps rule on synthetic manifests and allowlists; no secret."""
    repo_root = Path(__file__).resolve().parent.parent
    # This repository's own manifests pass against its own allowlist.
    try:
        own = DepsAllowlist.parse(_deps_read(repo_root, repo_root / DEPS_ALLOWLIST_REL, "allowlist"), "own")
        own_problems = deps_problems(deps_declarations(repo_root), own, own)
        if own_problems:
            errors.append(f"deps: this repository's manifests fail: {own_problems!r}")
    except DepsConfigError as exc:
        errors.append(f"deps: this repository's allowlist or manifests cannot be read: {exc}")

    allow = {
        "repositories": ["agent-action-capsule", "checkpointed-local-log", "scitt-cose"],
        "packages": {
            "cargo": {"checkpointed-local-log": "checkpointed-local-log", "capsule-emit": "capsule-emit"},
            "go": {"github.com/action-state-group/checkpointed-local-log/go": "checkpointed-local-log"},
            "npm": {"@action-state-group/cll": "checkpointed-local-log",
                    "@action-state-group/capsule-viewer": "capsule-viewer"},
            "pypi": {"scitt-cose": "scitt-cose", "checkpointed-local-log": "checkpointed-local-log",
                     "capsule-engine": "capsule-engine"},
        },
        "aliases": {"cargo": {"cll": "checkpointed-local-log"}, "npm": {}},
    }
    good = {
        "go/go.mod": (
            "module example.com/m\n\nrequire (\n"
            "\tgithub.com/action-state-group/checkpointed-local-log/go v0.4.0\n"
            "\tgithub.com/stretchr/testify v1.12.1 // indirect\n)\n"
            "replace example.com/x => ../x\n"
        ),
        "rust/Cargo.toml": (
            "[package]\nname = \"m\"\nrepository = \"https://github.com/action-state-group/other\"\n"
            "[dependencies]\nserde = \"1\"\n"
            "cll = { package = \"checkpointed-local-log\", version = \"0.6.0\" }\n"
            "[target.'cfg(unix)'.dev-dependencies]\ncheckpointed-local-log = \"0.6\"\n"
        ),
        "python/pyproject.toml": (
            "[project]\nname = \"m\"\ndependencies = [\"cryptography>=44\"]\n"
            "[project.urls]\nSource = \"https://github.com/action-state-group/other\"\n"
            "[project.optional-dependencies]\nx = [\"scitt_cose>=0.5\"]\n"
        ),
        "ts/package.json": json.dumps({
            "name": "@action-state-group/other",
            "repository": {"url": "git+https://github.com/action-state-group/other.git"},
            "devDependencies": {"@action-state-group/cll": "0.4.0", "prettier": "3.6.2"},
        }),
    }

    def run(files: dict[str, str], base: dict | None = None, head: dict | None = None,
            base_text: str | None = None, base_bytes: bytes | None = None) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "tree"
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            if head is not None:
                (root / ".github").mkdir(exist_ok=True)
                (root / DEPS_ALLOWLIST_REL).write_text(json.dumps(head), encoding="utf-8")
            base_path = Path(td) / "base.json"
            if base_bytes is None:
                base_bytes = (base_text if base_text is not None else json.dumps(base)).encode("utf-8")
            base_path.write_bytes(base_bytes)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = run_deps(root, base_path)
            return code, out.getvalue() + err.getvalue()

    def expect(label: str, want: int, files: dict[str, str], base: dict | None = None,
               head: dict | None = None, needle: str = "", **kw) -> None:
        code, text = run(files, base if base is not None else allow,
                         head if head is not None else allow, **kw)
        if code != want or needle not in text:
            errors.append(f"deps: {label}: expected exit {want} with {needle!r}, got {code}: {text.strip()!r}")

    def edit(rel: str, add: str) -> dict[str, str]:
        files = dict(good)
        files[rel] = files[rel] + add
        return files

    def pkg_json(**tables: dict) -> dict[str, str]:
        files = dict(good)
        doc = json.loads(good["ts/package.json"])
        doc.update(tables)
        files["ts/package.json"] = json.dumps(doc)
        return files

    def without(path: tuple[str, ...]) -> dict:
        data = json.loads(json.dumps(allow))
        node = data
        for key in path[:-1]:
            node = node[key]
        if isinstance(node, list):
            node.remove(path[-1])
        else:
            del node[path[-1]]
        return data

    expect("listed dependencies, aliases and third-party names pass; metadata is not read", 0, good)

    # An unlisted organization dependency fails in each manifest kind.
    expect("go.mod require of an unlisted repository", 1,
           edit("go/go.mod", "require github.com/action-state-group/capsule-ledger v1.0.0\n"),
           needle="'capsule-ledger' is not in 'repositories' of the base allowlist")
    expect("Cargo.toml git dependency on an unlisted repository", 1,
           edit("rust/Cargo.toml", "[build-dependencies]\nledger = { git = \"https://github.com/action-state-group/capsule-ledger\" }\n"),
           needle="[build-dependencies] ledger")
    expect("pyproject.toml direct URL to an unlisted repository", 1,
           edit("python/pyproject.toml", "[dependency-groups]\ng = [\"ledger @ git+https://github.com/action-state-group/capsule-ledger.git\"]\n"),
           needle="'capsule-ledger' is not in 'repositories'")
    expect("package.json GitHub shorthand to an unlisted repository", 1,
           pkg_json(dependencies={"ledger": "github:action-state-group/capsule-ledger#v1"}),
           needle="'capsule-ledger' is not in 'repositories'")
    expect("package.json unmapped package in the organization's scope", 1,
           pkg_json(dependencies={"@action-state-group/ledger": "1.0.0"}),
           needle="package '@action-state-group/ledger' is not in packages.npm")
    expect("inline script metadata naming an unlisted repository", 1,
           {**good, "examples/job.py": "# /// script\n# dependencies = [\"capsule-engine>=1\"]\n# ///\nprint(1)\n"},
           needle="examples/job.py: [script] dependencies capsule-engine")

    # Quoted Go paths, GitHub archive URLs, other source tables and CRLF scripts.
    expect("quoted go.mod require of an unlisted repository", 1,
           edit("go/go.mod", 'require "github.com/action-state-group/capsule-ledger" v1.0.0\n'),
           needle="'capsule-ledger' is not in 'repositories'")
    expect("quoted go.mod path with an escape, decoded as Go does", 1,
           edit("go/go.mod", 'require "github.com/action-state-group/capsule\\x2dledger" v1.0.0\n'),
           needle="'capsule-ledger' is not in 'repositories'")
    expect("quoted go.mod replace by an unlisted repository", 1,
           edit("go/go.mod", 'replace github.com/x/y => "github.com/action-state-group/capsule-ledger" v1.0.0\n'),
           needle="'capsule-ledger' is not in 'repositories'")
    expect("GitHub URL with a port", 1,
           edit("python/pyproject.toml", "z = [\"ledger @ git+https://github.com:443/action-state-group/capsule-ledger\"]\n"),
           needle="'capsule-ledger' is not in 'repositories'")
    expect("a GitHub URL only in another host's query is not the organization", 0,
           edit("python/pyproject.toml", "z = [\"ledger @ https://example.com/get?u=https://github.com/action-state-group/capsule-ledger\"]\n"))
    expect("GitHub archive API URL of an unlisted repository", 1,
           edit("python/pyproject.toml", "z = [\"ledger @ https://api.github.com/repos/action-state-group/capsule-ledger/tarball/v1\"]\n"),
           needle="'capsule-ledger' is not in 'repositories'")
    expect("a host that only ends in github.com is not the organization", 0,
           edit("python/pyproject.toml", "z = [\"ledger @ https://notgithub.com/action-state-group/capsule-ledger\"]\n"))
    expect("a workspace root's [tool.uv.sources] applies to a member's requirement", 1,
           {**good, "pyproject.toml": "[tool.uv.workspace]\nmembers = [\"python\"]\n[tool.uv.sources]\n"
                                      "cryptography = { git = \"https://github.com/action-state-group/capsule-ledger\" }\n"},
           needle="pyproject.toml: [tool.uv.sources] cryptography")
    expect("a percent-encoded organization or repository in a URL", 1,
           edit("python/pyproject.toml", "z = [\"ledger @ https://github.com/action%2Dstate-group/capsule%2Dledger\"]\n"),
           needle="'capsule-ledger' is not in 'repositories'")
    expect("an include-group entry in a dependency group", 0,
           edit("python/pyproject.toml", "[dependency-groups]\na = [\"pytest\"]\nb = [{ include-group = \"a\" }]\n"))
    expect("a table in [project] dependencies", 2,
           {**good, "python/pyproject.toml": "[project]\nname = \"m\"\ndependencies = [{ include-group = \"a\" }]\n"},
           needle="a requirement must be a string")
    expect("[tool.uv.sources] entry for an undeclared name resolves nothing", 0,
           edit("python/pyproject.toml", "[tool.uv.sources]\nledger = { git = \"https://github.com/action-state-group/capsule-ledger\" }\n"))
    expect("[tool.uv.sources] pointing a declared bare name at an unlisted repository", 1,
           edit("python/pyproject.toml", "z = [\"Ledger\"]\n[tool.uv.sources]\nledger = [{ git = \"https://github.com/action-state-group/capsule-ledger\", marker = \"sys_platform == 'linux'\" }]\n"),
           needle="[tool.uv.sources] ledger")
    expect("Poetry dependency from an unlisted repository", 1,
           edit("python/pyproject.toml", "[tool.poetry.group.dev.dependencies]\npython = \"^3.9\"\nledger = { git = \"git@github.com:action-state-group/capsule-ledger.git\" }\n"),
           needle="[tool.poetry.group.dev.dependencies] ledger")
    expect("inline script metadata with CRLF line endings", 1,
           {**good, "examples/job.py": "# /// script\r\n# dependencies = [\"capsule-engine>=1\"]\r\n# ///\r\n"},
           needle="examples/job.py: [script] dependencies capsule-engine")
    expect("a member's workspace = true entry is judged where the workspace declares it", 0,
           edit("rust/Cargo.toml", "capsule-emit = { workspace = true }\n"))
    expect("a wrongly typed npm dependency table", 2,
           pkg_json(dependencies=["x"]), needle="'dependencies' must be an object")
    expect("a wrongly typed Cargo target table", 2,
           {**good, "rust/Cargo.toml": "target = 1\n"}, needle="[target] must be a table")
    expect("a Cargo dependency table that is a list", 2,
           {**good, "rust/Cargo.toml": "dependencies = []\n"}, needle="[dependencies] must be a table")
    expect("inline script metadata whose dependencies are not a list", 2,
           {**good, "examples/job.py": "# /// script\n# dependencies = 1\n# ///\n"},
           needle="[script] dependencies must be a list")
    ws = {**good, "rust/Cargo.toml": (
        "[workspace]\nmembers = [\"m\"]\n[workspace.dependencies]\n"
        "cll = { package = \"checkpointed-local-log\", version = \"0.6\" }\n"),
        "rust/m/Cargo.toml": "[package]\nname = \"m\"\n[dependencies]\ncll = { workspace = true }\n"}
    expect("an approved rename declared by the workspace and inherited by a member", 0, ws)
    expect("an inherited workspace rename whose workspace declaration is not allowed", 1,
           {**ws, "rust/Cargo.toml": ws["rust/Cargo.toml"].replace("checkpointed-local-log", "capsule-emit")},
           needle="[workspace.dependencies] cll")
    code, text = run(pkg_json(dependencies={"@action-state-group/x\n::error::forged ##[error]y": "1"}), allow, allow)
    if code != 1 or "::error" in text or "##[" in text or "\\n: :error: :forged ## [error]y" not in text:
        errors.append(f"deps: a manifest key must not reach the log as a runner command, got {code}: {text!r}")

    # A known organization bare name whose repository is not allowed fails;
    # third-party bare names pass (the good tree holds serde, cryptography,
    # prettier and testify).
    expect("known organization bare name, repository not allowed (Cargo)", 1,
           edit("rust/Cargo.toml", "capsule-emit = \"0.1\"\n"),
           needle="'capsule-emit' is not in 'repositories'")
    expect("known organization bare name, repository not allowed (PyPI)", 1,
           edit("python/pyproject.toml", "y = [\"Capsule.Engine==1\"]\n"),
           needle="'capsule-engine' is not in 'repositories'")
    expect("unrelated crate that shares the alias's name passes", 0,
           edit("rust/Cargo.toml", "[dev-dependencies]\ncll = \"1\"\n"))

    # Renames: an unlisted alias fails; overrides and [replace] are read.
    expect("Cargo rename to an unlisted alias", 1,
           edit("rust/Cargo.toml", "log = { package = \"checkpointed-local-log\", version = \"0.6\" }\n"),
           needle="alias 'log' for 'checkpointed-local-log' is not in aliases.cargo of the base allowlist")
    expect("npm alias not in the allowlist", 1,
           pkg_json(dependencies={"cll2": "npm:@action-state-group/cll@0.4.0"}),
           needle="alias 'cll2'")
    expect("npm override to an unlisted repository", 1,
           pkg_json(overrides={"left-pad": {".": "github:action-state-group/capsule-ledger"}}),
           needle="overrides left-pad")
    expect("Cargo [replace] with an unlisted repository", 1,
           edit("rust/Cargo.toml", "[replace]\n\"serde:1.0.0\" = { git = \"https://github.com/action-state-group/capsule-ledger\" }\n"),
           needle="[replace] serde:1.0.0")
    expect("Go replace of a third-party module by an unlisted repository", 1,
           edit("go/go.mod", "replace github.com/x/y => github.com/action-state-group/capsule-ledger/go v1.0.0\n"),
           needle="replace => github.com/action-state-group/capsule-ledger/go")
    two_go = json.loads(json.dumps(allow))
    two_go["packages"]["go"]["github.com/action-state-group/scitt-cose/go"] = "scitt-cose"
    expect("Go replace between two listed repositories passes", 0,
           edit("go/go.mod", "replace github.com/action-state-group/checkpointed-local-log/go => github.com/action-state-group/scitt-cose/go v1.0.0\n"),
           base=two_go, head=two_go)

    # The trust boundary: the base allowlist decides as well as the head.
    widened = json.loads(json.dumps(allow))
    widened["repositories"].append("capsule-emit")
    expect("a pull request that allows its own new dependency", 1,
           edit("rust/Cargo.toml", "capsule-emit = \"0.1\"\n"), head=widened,
           needle="'capsule-emit' is not in 'repositories' of the base allowlist")
    expect("the same dependency once the base allows it", 0,
           edit("rust/Cargo.toml", "capsule-emit = \"0.1\"\n"), base=widened, head=widened)
    dropped = without(("packages", "pypi", "scitt-cose"))
    dropped["repositories"].remove("scitt-cose")
    expect("an allowlist change dropping a used name's mapping and its permission", 1,
           good, head=dropped,
           needle="package 'scitt-cose' is not in packages.pypi of the head allowlist")
    expect("an allowlist change dropping only a used name's mapping", 1,
           good, head=without(("packages", "npm", "@action-state-group/cll")),
           needle="package '@action-state-group/cll' is not in packages.npm of the head allowlist")
    expect("an allowlist change dropping only a used alias", 1,
           good, head=without(("aliases", "cargo", "cll")),
           needle="alias 'cll' for 'checkpointed-local-log' is not in aliases.cargo of the head allowlist")
    repointed = json.loads(json.dumps(allow))
    repointed["packages"]["pypi"]["scitt-cose"] = "checkpointed-local-log"
    expect("an allowlist change re-pointing a used name, permission unchanged", 1,
           good, head=repointed, needle="name different repositories")
    expect("an allowlist change dropping only a used repository", 1,
           good, head=without(("repositories", "scitt-cose")),
           needle="'scitt-cose' is not in 'repositories' of the head allowlist")

    # A missing, invalid or unreadable allowlist or manifest is exit 2.
    code, text = run(good, base=allow, head=None)
    if code != 2 or "head allowlist" not in text:
        errors.append(f"deps: missing head allowlist: expected exit 2, got {code}: {text.strip()!r}")
    for label, bad in (
        ("not JSON", "{"),
        ("duplicate key", '{"repositories": [], "repositories": [], "packages": {}, "aliases": {}}'),
        ("unknown key", json.dumps({**allow, "extra": 1})),
        ("missing ecosystem", json.dumps({**allow, "packages": {k: v for k, v in allow["packages"].items() if k != "go"}})),
        ("repository with a slash", json.dumps({**allow, "repositories": ["a/b"]})),
        ("alias to an unlisted package", json.dumps({**allow, "aliases": {"cargo": {"x": "serde"}, "npm": {}}})),
        ("names that collide after normalization", json.dumps({**allow, "packages": {
            **allow["packages"], "pypi": {"scitt-cose": "scitt-cose", "scitt_cose": "scitt-cose"}}})),
    ):
        code, text = run(good, head=allow, base_text=bad)
        if code != 2:
            errors.append(f"deps: invalid base allowlist ({label}): expected exit 2, got {code}: {text.strip()!r}")
    code, text = run(good, head=allow, base_bytes=json.dumps(allow).encode("utf-8").replace(b"scitt-cose", b"scitt-\xffcose", 1))
    if code != 2:
        errors.append(f"deps: non-UTF-8 base allowlist: expected exit 2, got {code}")
    expect("manifest that is not valid TOML", 2, {**good, "rust/Cargo.toml": "[dependencies\n"}, needle="not valid TOML")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / ".github").mkdir()
        (root / DEPS_ALLOWLIST_REL).write_text(json.dumps(allow), encoding="utf-8")
        (root / "real.toml").write_text("[dependencies]\n", encoding="utf-8")
        (root / "Cargo.toml").symlink_to(root / "real.toml")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = run_deps(root, root / DEPS_ALLOWLIST_REL)
        if code != 2 or "Cargo.toml" not in err.getvalue():
            errors.append(f"deps: symlinked manifest: expected exit 2 naming it, got {code}: {err.getvalue()!r}")
        (root / ".git").mkdir()  # a broken repository: git ls-files fails
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = run_deps(root, root / DEPS_ALLOWLIST_REL)
        if code != 2 or "git ls-files failed" not in err.getvalue():
            errors.append(f"deps: failed git ls-files: expected exit 2, got {code}")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        if main(["--deps", ""]) != 2 or main(["--deps"]) != 2:
            errors.append("deps: an empty or missing scan root must exit 2")


def _echo_self_tests(errors: list[str]) -> None:
    """Only a draft's own source echo is decoded; any other comment is scanned as written."""
    term = "zzmadeupterm"

    def encode(data: bytes, header: bytes = _ECHO_HEADER, trailer: bytes = b"") -> str:
        deflate = zlib.compressobj(wbits=-15)
        member = header + deflate.compress(data) + deflate.flush()
        member += zlib.crc32(data).to_bytes(4, "little") + len(data).to_bytes(4, "little")
        return base64.b64encode(member + trailer).decode("ascii")

    def draft(body: str, after: str = "") -> str:
        return f"<rfc>\n<t>clean</t>\n<!-- ##markdown-source:\n{body}\n\n-->\n{after}\n</rfc>\n"

    def hits(name: str, content: str, needle: str) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            return scan(Path(td), re.compile(re.escape(needle)), (), reveal=True)

    xml = "spec/draft-x-00.xml"
    found = hits(xml, draft(encode(f"one\n{term}\n".encode())), term)
    if found != [f"{xml}:3: '{term}'"]:
        errors.append(f"echo test failed: a term in the decoded source was not reported: {found!r}")

    # A stretch of the base64 itself stands for a chance match: not reported when
    # the echo is decoded, reported whenever the comment is scanned as written.
    source = b"clean source text, nothing to report here\n"
    good = encode(source)
    if hits(xml, draft(good), good[16:28]):
        errors.append("echo test failed: a valid source echo was scanned as written")

    flagged_header = bytes.fromhex("1f8b0808000000000003") + b"n\0"
    broken_crc = bytearray(base64.b64decode(good))
    broken_crc[-8] ^= 1
    as_written = {
        "outside spec/": ("other/draft-x-00.xml", draft(good), good),
        "not a draft": ("spec/other.xml", draft(good), good),
        "not XML": ("spec/draft-x-00.md", draft(good), good),
        "not the last node": (xml, draft(good, after="<t>more</t>"), good),
        "unclosed": (xml, f"<rfc>\n<!-- ##markdown-source:\n{good}\n</rfc>\n", good),
    }
    for label, body in {
        "header with a name field": encode(source, header=flagged_header),
        "trailing data": encode(source, trailer=b"more"),
        "second member": encode(source, trailer=base64.b64decode(good)),
        "truncated": base64.b64encode(base64.b64decode(good)[:-4]).decode("ascii"),
        "bad checksum": base64.b64encode(bytes(broken_crc)).decode("ascii"),
        "not UTF-8": encode(b"\xff\xfe" + source),
        "decoded too large": encode(b"a" * (_ECHO_MAX_DECODED + 1)),
    }.items():
        as_written[label] = (xml, draft(body), body)
    for label, (name, content, body) in as_written.items():
        if not hits(name, content, body[16:28]):
            errors.append(f"echo test failed ({label}): the comment was not scanned as written")

    if not hits(xml, draft(term), term):
        errors.append("echo test failed: plain text in the comment was not reported")

    # Many unclosed openers must not make the run time grow quadratically.
    openers = "<!-- ##markdown-source:\n" * 100_000 + term + "\n"
    started = time.monotonic()
    for name, content in ((xml, f"<rfc>\n{openers}-->\n</rfc>\n"), ("doc.md", openers)):
        if not hits(name, content, term):
            errors.append(f"echo test failed: term after unclosed openers not reported in {name}")
    if time.monotonic() - started > 10:
        errors.append("echo test failed: scanning many unclosed openers took over 10 s")

    # The adoption-claim check reads the same text: a claim in a plain comment,
    # and one in the decoded source echo, are both reported.
    claim = "used by Buzz"
    for name, content, line in (
        ("doc.md", f"<!-- ##markdown-source:\n{claim}\n-->\n", 2),
        (xml, draft(encode(f"one\n{claim}\n".encode())), 3),
    ):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            found = scan_claims(Path(td), reveal=True)
        if found != [f"{name}:{line}: adoption claim about a reference project: '{claim}'"]:
            errors.append(f"echo claim test failed in {name}: {found!r}")


def _run_self_tests() -> None:
    """Anton two-occurrence test: span-based allow-phrase exemption.

    One occurrence of the term inside the allow-phrase span → exempt.
    One occurrence outside → flagged.  Both on the same line.
    """
    errors: list[str] = []
    pattern = re.compile(r"reserved", re.IGNORECASE)
    allow: tuple[str, ...] = ("use of reserved keyword",)

    # Occurrence entirely outside any allow-phrase → must be flagged.
    line1 = "reserved word found here"
    hits1 = _line_offenders(line1, pattern, allow)
    if hits1 != ["reserved"]:
        errors.append(
            f"two-occurrence test 1 failed: expected ['reserved'], got {hits1!r}"
        )

    # Occurrence inside the allow-phrase → must be exempt.
    line2 = "see use of reserved keyword in docs"
    hits2 = _line_offenders(line2, pattern, allow)
    if hits2 != []:
        errors.append(
            f"two-occurrence test 2 failed: expected [], got {hits2!r}"
        )

    # Two occurrences on the same line: one inside the phrase (exempt), one outside (flagged).
    line3 = "reserved is bad but use of reserved keyword is documented"
    hits3 = _line_offenders(line3, pattern, allow)
    if len(hits3) != 1 or hits3[0].lower() != "reserved":
        errors.append(
            f"two-occurrence test 3 failed: expected exactly one 'reserved', got {hits3!r}"
        )

    _echo_self_tests(errors)

    # Redaction: the matched term must never appear in redacted output, and
    # must appear when the caller explicitly opts in. Run against a real tree
    # rather than _line_offenders, since scan() is what formats the output.
    # The stand-in term must not collide with the wording of the redaction
    # label itself, or "term absent from the output" cannot be asserted.
    secret_term = "zzsecretterm"
    pattern3 = re.compile(re.escape(secret_term), re.IGNORECASE)

    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        (troot / "doc.md").write_text(
            f"{secret_term} here\nclean line\n{secret_term} and {secret_term}\n",
            encoding="utf-8",
        )

        redacted = scan(troot, pattern3, (), reveal=False)
        if any(secret_term in o.lower() for o in redacted):
            errors.append(
                f"redaction test failed: matched term echoed in redacted "
                f"output: {redacted!r}"
            )
        if redacted != [
            "doc.md:1: 1 reserved term (redacted)",
            "doc.md:3: 2 reserved terms (redacted)",
        ]:
            errors.append(
                f"redaction test failed: expected path:line + per-line count, "
                f"got {redacted!r}"
            )

        # The default path, with no reveal argument and no env set, is the one
        # a fork run actually takes — assert it directly. Passing reveal=False
        # above only proves the formatting branch, not that it is the default.
        prior = os.environ.pop("NEUTRALITY_REVEAL", None)
        try:
            defaulted = scan(troot, pattern3, ())
        finally:
            if prior is not None:
                os.environ["NEUTRALITY_REVEAL"] = prior
        if defaulted != redacted:
            errors.append(
                f"redaction-default test failed: with NEUTRALITY_REVEAL unset "
                f"scan() must redact, got {defaulted!r}"
            )

        revealed = scan(troot, pattern3, (), reveal=True)
        if revealed != [f"doc.md:1: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'"]:
            errors.append(
                f"reveal test failed: expected one entry per hit with the term, "
                f"got {revealed!r}"
            )

    # Default must be redacted: an unset NEUTRALITY_REVEAL is the untrusted
    # case, and this is the assertion that keeps redaction opt-in rather than
    # opt-out if the env plumbing is ever changed.
    # Under GitHub Actions no value opts in, whatever the workflow sets.
    for value, actions, expected in (
        ("", "", False), ("0", "", False), ("no", "", False), ("false", "", False),
        ("1", "", True), ("true", "", True), ("YES", "", True),
        ("1", "true", False), ("true", "TRUE", False), ("yes", " TrUe ", False),
        ("", "true", False), ("1", "false", True),
    ):
        prior = os.environ.get("NEUTRALITY_REVEAL")
        prior_actions = os.environ.get("GITHUB_ACTIONS")
        try:
            for name, v in (("NEUTRALITY_REVEAL", value), ("GITHUB_ACTIONS", actions)):
                if v:
                    os.environ[name] = v
                else:
                    os.environ.pop(name, None)
            if _reveal_matches() is not expected:
                errors.append(
                    f"reveal-env test failed: NEUTRALITY_REVEAL={value!r} "
                    f"GITHUB_ACTIONS={actions!r} should be {expected}"
                )
        finally:
            for name, v in (("NEUTRALITY_REVEAL", prior), ("GITHUB_ACTIONS", prior_actions)):
                if v is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = v

    # CI output carries NOTHING that varies with the input. Redacting the term
    # is not enough: path:line describes the scanned content, so one candidate
    # per line turns the log into a per-line oracle. This asserts the whole-run
    # output (stdout and stderr), not scan()'s return value, because main() is
    # what the log actually sees. It covers both forms without the opt-in: the
    # variable unset, and the literal "false" the workflow sets on every CI run.
    # The scanner runs as a child process, as in CI, so a write that bypasses
    # sys.stdout or sys.stderr (to the file descriptor, or from a subprocess)
    # is caught as well. Under GitHub Actions the same holds even with the
    # opt-in set, since a pull request's own workflow copy could set it. The
    # child gets the placeholder term list and neither variable inherited from
    # the caller's environment.
    base_env = {k: v for k, v in os.environ.items()
                if k not in ("NEUTRALITY_REVEAL", "GITHUB_ACTIONS")}
    base_env["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
    for reveal_env, actions in ((None, None), ("false", None), (None, "true"),
                                ("false", "true"), ("1", "true")):
        label = "unset" if reveal_env is None else repr(reveal_env)
        if actions:
            label += ", GITHUB_ACTIONS=true"
        with tempfile.TemporaryDirectory() as td:
            troot = Path(td) / "first"
            troot.mkdir()
            (troot / "secretfile.md").write_text(
                f"clean line\n{secret_term} here\nclean\n", encoding="utf-8"
            )
            # A second tree differing in filename, line number and hit count
            # must produce byte-identical output. This catches leaks nobody
            # thought to enumerate, which a list of forbidden substrings cannot.
            other = Path(td) / "second"
            other.mkdir()
            (other / "wholly-different-name.md").write_text(
                f"{secret_term}\n{secret_term} and {secret_term}\n",
                encoding="utf-8",
            )
            env = dict(base_env)
            if reveal_env is not None:
                env["NEUTRALITY_REVEAL"] = reveal_env
            if actions is not None:
                env["GITHUB_ACTIONS"] = actions
            for tree in (troot, other):
                r = subprocess.run(
                    [sys.executable, "-I", str(Path(__file__).resolve()), str(tree)],
                    env=env, capture_output=True, text=True, check=False,
                )
                where = f"CI-output test (NEUTRALITY_REVEAL {label}, {tree.name})"
                if r.returncode != 1:
                    errors.append(f"{where}: expected exit 1, got {r.returncode}")
                if r.stdout != CI_VERDICT + "\n":
                    errors.append(
                        f"{where}: stdout must be exactly the constant verdict, "
                        f"got {r.stdout!r}"
                    )
                if r.stderr:
                    errors.append(f"{where}: stderr must be empty, got {r.stderr!r}")
    if secret_term in CI_VERDICT.lower():
        errors.append("CI-output test failed: the verdict itself names the stand-in term")

    # The documented local opt-in (outside Actions) still shows the detail.
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "local.md").write_text(f"clean\n{secret_term}\n", encoding="utf-8")
        r = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), td],
            env={**base_env, "NEUTRALITY_REVEAL": "1"},
            capture_output=True, text=True, check=False,
        )
        if r.returncode != 1 or f"local.md:2: '{secret_term}'" not in r.stdout:
            errors.append(
                f"local opt-in test failed: expected exit 1 and local.md:2 with the "
                f"term, got {r.returncode} {r.stdout!r} {r.stderr!r}"
            )

    # The CI decision lives in the workflow: the scan step must pin the opt-in
    # to the literal "false" on every event, never compute it.
    errors.extend(_check_workflow_reveal_pin(WORKFLOW_PATH))
    scan_run = SCAN_RUN_LINE[len("run: "):]
    self_test = (
        "      - name: Neutrality scanner self-test\n"
        f"        {SELF_TEST_RUN_LINE}\n"
    )
    pin = '          NEUTRALITY_REVEAL: "false"\n'
    good = (
        "jobs:\n  neutrality:\n    steps:\n" + self_test +
        "      - name: Reserved-vocabulary neutrality scan (term list from secret)\n"
        "        env:\n          NEUTRALITY_TERMS: ${{ secrets.NEUTRALITY_TERMS }}\n"
        + pin + f"        run: {scan_run}\n"
    )
    scan_step = f"      - name: Scan\n        run: {scan_run}\n"
    deps_job = (
        "  dependencies:\n    steps:\n      - name: Dependency allowlist\n"
        "        env:\n          SCAN_ROOT: pr\n"
        f"        {DEPS_RUN_LINE}\n"
        f"      - name: Bootstrap\n        {DEPS_BOOTSTRAP_RUN_LINE}\n"
    )
    for name, text, should_pass in (
        ("the pin on the scan step", good, True),
        ("a computed expression",
         good.replace('"false"', "${{ github.event_name != 'pull_request' }}"), False),
        ('"true"', good.replace('"false"', '"true"'), False),
        ("no pin", good.replace(pin, ""), False),
        ("a pin only at workflow level",
         'env:\n  NEUTRALITY_REVEAL: "false"\n' + good.replace(pin, ""), False),
        ("a pin only at job level", good.replace(pin, "").replace(
            "    steps:\n", '    env:\n      NEUTRALITY_REVEAL: "false"\n    steps:\n'), False),
        ("a duplicate on another step",
         good + '      - name: Other\n        env:\n          NEUTRALITY_REVEAL: "1"\n'
                "        run: echo other\n", False),
        ("the pin on a step that only mentions the scanner",
         good.replace(scan_run, 'echo "see python .github/neutrality_scan.py"')
         + scan_step, False),
        ("the pin on the self-test step only",
         "jobs:\n  neutrality:\n    steps:\n"
         "      - name: Neutrality scanner self-test\n        env:\n" + pin
         + f"        {SELF_TEST_RUN_LINE}\n" + scan_step, False),
        ("a second scan step", good + scan_step, False),
        ("a block run: for the scan",
         good.replace(f"        run: {scan_run}\n",
                      f"        run: |\n          {scan_run}\n"), False),
        ("an unpinned block-script scan beside the pinned one",
         good + f"      - name: Extra\n        run: |\n          {scan_run}\n", False),
        ("an unpinned block-script scan over another root",
         good + "      - name: Extra\n        run: |\n"
                "          python .github/neutrality_scan.py pr\n", False),
        ("an extra block scan whose line ends in a self-test comment",
         good + f"      - name: Extra\n        run: |\n          {scan_run}  # --self-test\n",
         False),
        ("a whole pinned scan step only printed inside a heredoc",
         "jobs:\n  neutrality:\n    steps:\n" + self_test
         + "      - name: Scan\n        run: |\n          cat <<'X'\n"
         + "".join("      " + ln + "\n" for ln in good.splitlines()[-5:])
         + "          X\n", False),
        ("a whole pinned scan step inside a quoted multi-line run value",
         "jobs:\n  neutrality:\n    steps:\n" + self_test
         + "      - name: Scan\n        run: 'cat <<X\n"
         + "".join("      " + ln + "\n" for ln in good.splitlines()[-5:])
         + "          X'\n", False),
        ("a plain continuation folded into the scan's run value",
         good + "          || true\n", False),
        ("a deeper YAML comment after the scan line",
         good + "          # a note\n", True),
        ("a whole pinned scan step in a block scalar whose indicator is on the next line",
         "jobs:\n  neutrality:\n    steps:\n" + self_test
         + "      - name: Scan\n        run:\n          |\n          cat <<'X'\n"
         + "".join("      " + ln + "\n" for ln in good.splitlines()[-5:])
         + "          X\n", False),
        ("a whole pinned scan step in a quoted scalar that starts on the next line",
         "jobs:\n  neutrality:\n    steps:\n" + self_test
         + "      - name: Scan\n        run:\n          'cat <<X\n"
         + "".join("      " + ln + "\n" for ln in good.splitlines()[-5:])
         + "          X'\n", False),
        ("a whole pinned scan step in a block scalar sequence item",
         "jobs:\n  neutrality:\n    steps:\n" + self_test
         + "      - name: Scan\n        run: echo\n        notes:\n          - |\n"
         + "".join("      " + ln + "\n" for ln in good.splitlines()[-5:]), False),
        ("a pin inside a scalar value only",
         good.replace(pin, "").replace(
             "        env:\n", '        env:\n          NOTE: x\n            NEUTRALITY_REVEAL: "false"\n'),
         False),
        ("a whole pinned scan step in a block scalar under a quoted run key",
         "jobs:\n  neutrality:\n    steps:\n" + self_test
         + "      - name: Scan\n        \"run\": |\n          cat <<'X'\n"
         + "".join("      " + ln + "\n" for ln in good.splitlines()[-5:])
         + "          X\n", False),
        ("a quoted key under the scan step's env:", good.replace(
            "          NEUTRALITY_TERMS:", '          "NEUTRALITY_TERMS":'), False),
        ("a flow mapping step", good + "      - {name: Other, run: echo}\n", False),
        ("an anchored step", good + "      - &other\n        name: Other\n", False),
        ("a following step after the scan step", good + "      - name: Later\n        run: echo done\n",
         True),
        ("the scan line only printed inside the pinned step's block script",
         good.replace(f"        run: {scan_run}\n",
                      f"        run: |\n          cat <<'X'\n          run: {scan_run}\n"
                      "          X\n"), False),
        ("a secret-free dependency job beside the pinned scan",
         good + deps_job, True),
        ("a dependency line folding a second scan into its run value",
         good + deps_job + "          && python .github/neutrality_scan.py pr\n", False),
        ("a folded continuation after a dependency line",
         good + deps_job + "          || true\n", False),
        ("a dependency line inside a block script",
         good + "  dependencies:\n    steps:\n      - name: D\n        run: |\n"
         f"          {DEPS_RUN_LINE}\n", False),
        ("an unpinned scan in a block script after a dependency line",
         good + deps_job.replace(f"        {DEPS_RUN_LINE}\n",
                                 f"        run: |\n          {DEPS_RUN_LINE[5:]}\n"
                                 "          python .github/neutrality_scan.py pr\n"), False),
    ):
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "neutrality.yml"
            wf.write_text(text, encoding="utf-8")
            problems = _check_workflow_reveal_pin(wf)
        if bool(problems) == should_pass:
            errors.append(
                f"workflow-pin checker test failed for {name}: got {problems!r}"
            )

    # Links are never followed: a link to a file outside the root, a linked
    # directory, and a real directory reached through a linked parent are all
    # skipped, and the outside file's text never reaches the output. Checked
    # both on a plain tree and as tracked files in a git checkout (the path a
    # CI run takes).
    if hasattr(os, "symlink"):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.md").write_text(f"{secret_term}\n", encoding="utf-8")
            troot = base / "root"
            troot.mkdir()
            (troot / "clean.md").write_text("clean\n", encoding="utf-8")
            os.symlink(outside / "secret.md", troot / "link.md")
            os.symlink(outside, troot / "linked-dir")
            (outside / "sub").mkdir()
            (outside / "sub" / "deep.md").write_text(f"{secret_term}\n", encoding="utf-8")
            if _read_regular_file(troot, troot / "link.md") is not None:
                errors.append("symlink test failed: a link to a file outside the root was read")
            if _read_regular_file(troot, troot / "linked-dir" / "secret.md") is not None:
                errors.append("symlink test failed: a file under a linked directory was read")
            if _read_regular_file(troot, troot / "linked-dir" / "sub" / "deep.md") is not None:
                errors.append("symlink test failed: a file under a linked parent was read")
            found = scan(troot, pattern3, (), reveal=True)
            if found:
                errors.append(f"symlink test failed: the plain-tree scan read through a link: {found!r}")
            if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
                git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
                subprocess.run(git + ["init", "-q"], check=True)
                subprocess.run(git + ["add", "-A"], check=True)
                subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
                tracked = subprocess.run(git + ["ls-files"], capture_output=True, text=True).stdout
                if "link.md" not in tracked:
                    errors.append("symlink test setup failed: the link is not a tracked file")
                found = scan(troot, pattern3, (), reveal=True)
                if found:
                    errors.append(f"symlink test failed: the git-tracked scan read through a link: {found!r}")
            (troot / "inner").mkdir()
            (troot / "inner" / "real.md").write_text("inside\n", encoding="utf-8")
            os.symlink(troot / "inner", troot / "inner-link")
            if _read_regular_file(troot, troot / "inner-link" / "real.md") is not None:
                errors.append("symlink test failed: a path through a linked directory inside the root was read")
            if _read_regular_file(troot, troot / "inner" / "real.md") != "inside\n":
                errors.append("symlink test failed: the same file by its real path was not read")
            if _read_regular_file(troot, troot / "clean.md") != "clean\n":
                errors.append("symlink test failed: a regular file inside the root was not read")

    # Every tracked name is scanned, however unusual: a non-ASCII character, a
    # newline or a quote in a name must not make the file invisible.
    if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
        with tempfile.TemporaryDirectory() as td:
            troot = Path(td)
            odd = ["caf\u00e9.md", "a\nb.md", 'q"x.md']
            for name in odd:
                try:
                    (troot / name).write_text(f"{secret_term}\n", encoding="utf-8")
                except OSError:
                    odd.remove(name)
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
            subprocess.run(git + ["init", "-q"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
            found = scan(troot, pattern3, (), reveal=True)
            flagged = {o.rsplit(":", 2)[0] for o in found}
            missing = [n for n in odd if n not in flagged]
            if missing:
                errors.append(f"tracked-name test failed: files with these names were not scanned: {missing!r}")

    # Reference-project adoption claims: every claim shape fails, a neutral
    # mention and the disclaimer pass.
    claims = (
        "Buzz uses Agent Action Capsule for its job records.",
        "The Buzz project has adopted these profiles.",
        "Buzz endorses this format.",
        "Buzz integrates capsule-emit at the relay.",
        "These vectors are used by Buzz in production.",
        "The format is used by the Buzz project.",
        "See Buzz's moderation profile below.",
        "Buzz’s integration ships next month.",
        "First Buzz Evidence Contract profiles.",
        "the buzz.agent-job profile is a Buzz profile",
        "Buzz\nuses this record shape.",
        "This is not new. Buzz adopts it.",
    )
    for c in claims:
        if not _claim_offenders(c):
            errors.append(f"adoption-claim test failed: claim not caught: {c!r}")
    neutral = (
        "The open-source Buzz project is used as the reference example of such a host.",
        "The profiles are not adopted, endorsed, or used by the Buzz project, and nothing "
        "here describes Buzz's own practices.",
        "Buzz used as the open-source reference example.",
        "Profiles written for Nostr-based agent hosts, such as Buzz.",
        "Nothing here says Buzz uses this work.",
        "A buzzword is not a claim, and a buzzer adopts nothing.",
    )
    for n in neutral:
        found = _claim_offenders(n)
        if found:
            errors.append(f"adoption-claim test failed: neutral text flagged: {n!r} -> {found!r}")
    # The wrapped disclaimer, as it reads in a hard-wrapped Markdown file, passes;
    # a claim placed after it in a new sentence is still caught, on its own line.
    disclaimer = (
        "**About the name Buzz in this file.** These profiles are written for\n"
        "agent hosts that run over the Nostr transport. The open-source Buzz project is used as the\n"
        "reference example of such a host. The\n"
        "profiles are not adopted, endorsed, or used by the Buzz project, and nothing here describes Buzz's\n"
        "own practices.\n"
    )
    if _claim_offenders(disclaimer):
        errors.append(f"adoption-claim test failed: disclaimer flagged: {_claim_offenders(disclaimer)!r}")
    tail = _claim_offenders(disclaimer + "Buzz uses them anyway.\n")
    if [ln for ln, _ in tail] != [6]:
        errors.append(f"adoption-claim test failed: claim after disclaimer not caught on line 6: {tail!r}")
    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        (troot / "a.ts").write_text("// used by Buzz\n", encoding="utf-8")
        (troot / "b.md").write_text(disclaimer, encoding="utf-8")
        found = scan_claims(troot, reveal=True)
        if found != ["a.ts:1: adoption claim about a reference project: 'used by Buzz'"]:
            errors.append(f"adoption-claim scan test failed: got {found!r}")
        if scan_claims(troot, reveal=False) != ["a.ts:1: adoption claim about a reference project (redacted)"]:
            errors.append("adoption-claim scan test failed: redacted form wrong")

    # A double-encoded NEUTRALITY_TERMS (a JSON string containing the object)
    # is REFUSED with exit 2, never unwrapped and scanned.
    prior_terms = os.environ.get("NEUTRALITY_TERMS")
    try:
        os.environ["NEUTRALITY_TERMS"] = json.dumps(json.dumps({"substring": ["x"]}))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                _load_config()
                errors.append("double-encoded NEUTRALITY_TERMS was accepted; it must be refused")
            except SystemExit as exc:
                if exc.code != 2:
                    errors.append(f"double-encoded NEUTRALITY_TERMS: expected exit 2, got {exc.code}")
                elif "not a JSON string" not in err.getvalue():
                    errors.append("double-encoded NEUTRALITY_TERMS: error message does not name the fix")
    finally:
        if prior_terms is None:
            os.environ.pop("NEUTRALITY_TERMS", None)
        else:
            os.environ["NEUTRALITY_TERMS"] = prior_terms

    _deps_self_tests(errors)

    if errors:
        print("NEUTRALITY SELF-TEST FAILURES:")
        for e in errors:
            print(f"  {e}")
        raise SystemExit(1)

    print("neutrality self-test: OK (span-based allow-phrase exemption; no links followed; every tracked name scanned; redacted by default; no reveal under GitHub Actions; workflow pins reveal off; reference-project adoption claims caught, disclaimer passes; dependency allowlist enforced against base and head)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if argv and argv[0] == "--self-test":
        _run_self_tests()
        return 0

    if argv and argv[0] == "--deps":
        rest = argv[1:]
        base = DEPS_BASE_ALLOWLIST
        if len(rest) >= 2 and rest[-2] == "--base-allowlist":
            base, rest = Path(rest[-1]), rest[:-2]
        if len(rest) != 1 or not rest[0]:
            print("usage: neutrality_scan.py --deps ROOT [--base-allowlist PATH]", file=sys.stderr)
            return 2
        return run_deps(Path(rest[0]), base)

    if argv and argv[0] == "--claims-only":
        if len(argv) > 2 or argv[1:2] and argv[1].startswith("-"):
            print("usage: neutrality_scan.py --claims-only [ROOT]", file=sys.stderr)
            return 2
        root = Path(argv[1]) if len(argv) > 1 else Path(".")
        found = scan_claims(root, reveal=True)
        for o in found:
            print(f"  {o}")
        print(f"adoption claims: {len(found)}")
        return 1 if found else 0

    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--page-dir", action="append", default=[])
    args = parser.parse_args(argv)
    root = Path(args.root)
    pattern, allow = _load_config()
    pages: set[Path] = set()
    offenders = scan(root, pattern, allow, pages=pages if args.page_dir else None) + scan_claims(root)
    empty = [d for d in args.page_dir if not any(p.is_relative_to(d) for p in pages)]
    if empty:
        print(f"error: no page text read under: {', '.join(empty)}", file=sys.stderr)
        return 2
    if offenders:
        if not _reveal_matches():
            # Every CI run: verdict only. The location count is the same oracle
            # at lower resolution, so it is withheld too.
            print(CI_VERDICT)
            return 1
        # "location(s)", not "hit(s)": a redacted entry collapses every hit on a
        # line into one entry carrying its own count, so entry count == hit
        # count only on a revealing run.
        print(
            f"NEUTRALITY VIOLATION: reserved vocabulary present "
            f"({len(offenders)} location(s)):"
        )
        for o in offenders:
            print(f"  {o}")
        print("\nThis public repo must carry none of the reserved vocabulary. "
              "Remove the flagged content.")
        return 1
    print("OK: no reserved vocabulary found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
