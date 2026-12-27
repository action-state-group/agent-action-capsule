#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The check to run before a push: lint, vet, format and the tests a change touches.

    python3 scripts/check_touched.py [--list] [base]

The change is every file that differs between `base` and HEAD; `base` defaults
to the merge base of origin/main and HEAD, so every commit of the branch counts.
Without `base`, tests are chosen from the files that differ from ASG_CHECK_BASE
when it is set: the branch's last commit that passed (asg-local-check sets it),
which HEAD must descend from. The DCO, changelog fragment and dependency
allowlist checks still judge the whole branch.
`--list` prints the commands and runs none of them.

The full suite runs on the pull request's CI; scripts/check.sh runs all of it
locally. What this leaves to CI: dependents of a touched Go package or Rust
crate, Python 3.9, Rust feature combinations, the cross-language interlocks,
vector regeneration and drift checks, browser conformance, the spec rebuild,
packaging, the pinned legacy verifier and the secret-term scans.

Tests run against the checkpointed-local-log source snapshot CI uses
(scripts/cll_source.py), fetched when a step needs it. Rust steps update
rust/Cargo.lock for it and restore the file before exiting.

Needs git, uv, and for the trees a change touches, Go, npm or Rust.
"""
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTHON = "3.12"
# Where the checkpointed-local-log snapshot goes; main() uses a temporary directory.
CLL = "CLL"
SCHEMA_ENV = ["--with-editable", "python[envelope]", "--with", "jsonschema"]
SPEC_CHECKS = [
    ["check_verdict_class_refs.py"],
]
# Names too common to say which test reads a changed file.
GENERIC_NAMES = {"README.md", "CHANGELOG.md", "SHA256SUMS", "vectors.json", "manifest.json", "input.json", "expected.json"}


def py_env(extras, cll):
    """The extras python.yml installs, with the CLL snapshot the bundle tests
    need and jsonschema for the schema tests: without either they are skipped,
    not failed."""
    return ["--with-editable", extras, "--with", cll + "/src/python", "--with", "jsonschema"]


def cll_step(*args):
    return step(["python3", "scripts/cll_source.py", *args])


def uv(env, *args):
    return ["uv", "run", "-q", "--no-project", "--python", PYTHON, *env, *args]


def step(argv, cwd="."):
    return (list(argv), cwd)


def test_sources(root):
    """Each language's test files, as (language, path relative to root)."""
    for lang, pattern in (
        ("python", "python/tests/test_*.py"),
        ("go", "go/**/*_test.go"),
        ("ts", "ts/test/**/*.test.ts"),
        ("rust", "rust/*/tests/*.rs"),
    ):
        for path in sorted(root.glob(pattern)):
            yield lang, path.relative_to(root).as_posix()


def go_package(root, path):
    """The package of a file under go/, as ./dir, or ./... when none holds it."""
    directory = (root / path).parent
    while directory != root / "go" and root / "go" in directory.parents:
        # testdata belongs to the package above it.
        if "testdata" not in directory.relative_to(root).parts and any(directory.glob("*.go")):
            return "./" + directory.relative_to(root / "go").as_posix()
        directory = directory.parent
    return "./..."


def select(root, files):
    """What each language must run for the changed files."""
    sel = {
        "python_all": False, "python": set(), "go": set(), "ts_all": False, "ts": set(),
        "rust_all": False, "rust": set(), "rust_tests": set(),
    }
    # Changed files outside the code trees, matched against test sources: a
    # source reads one when it holds every string of an entry.
    named = set()
    vector_sets = json.loads((root / "scripts" / "vector_sets.json").read_text())
    vector_sets.pop("_comment", None)
    # It picks the checkpointed-local-log every language's tests run against.
    if "scripts/cll_source.py" in files:
        sel.update(python_all=True, ts_all=True, rust_all=True)
        sel["go"].add("./...")
    for path in files:
        parts = path.split("/")
        exists = (root / path).is_file()
        if parts[0] in ("python", "go", "ts", "rust") and parts[-1] in ("README.md", "CHANGELOG.md"):
            continue  # no test reads a tree's prose
        if parts[0] == "python":
            if re.fullmatch(r"python/tests/test_[^/]*\.py", path) and exists:
                sel["python"].add(path[len("python/"):])
            else:
                # Tests reach library code through re-exports, so there is no
                # reliable file-to-test map; the whole suite is short.
                sel["python_all"] = True
        elif parts[0] == "go":
            sel["go"].add("./..." if path in ("go/go.mod", "go/go.sum") else go_package(root, path))
        elif parts[0] == "ts":
            if exists and re.fullmatch(r"ts/(src|test)/.*\.tsx?", path) and "testdata" not in parts:
                sel["ts"].add(path[len("ts/"):])
            else:
                sel["ts_all"] = True
        elif parts[0] == "rust":
            if len(parts) > 2 and (root / "rust" / parts[1] / "Cargo.toml").is_file():
                sel["rust"].add(parts[1])
            else:
                sel["rust_all"] = True
        elif parts[0] in ("vectors", "provenance-mode-vectors"):
            if parts[0] == "vectors":
                # vectors/SHA256SUMS lists every file below it, and not every
                # generator rewrites it.
                sel["python"].add("tests/test_vectors_sha256sums.py")
            for prefix, tests in vector_sets.items():
                if path.startswith(prefix):
                    sel["python"].update("tests/" + t for t in tests.get("python", []))
                    sel["go"].update(tests.get("go", []))
                    sel["ts"].update("test/" + t for t in tests.get("ts", []))
                    sel["rust_tests"].update(tests.get("rust", []))
            # The map is the conformance runner's, not every reader: add the
            # tests that name the file, or every directory down to it (one name
            # such as "envelope" alone matches far too much).
            if len(parts) > 2:
                named.add(tuple(parts[1:-1]))
            if parts[-1] not in GENERIC_NAMES:
                named.add((parts[-1],))
        elif parts[-1] not in GENERIC_NAMES:
            named.add((parts[-1],))
    if named:
        for lang, source in test_sources(root):
            text = (root / source).read_text(errors="replace")
            if not any(all(name in text for name in names) for names in named):
                continue
            if lang == "python":
                sel["python"].add(source[len("python/"):])
            elif lang == "go":
                sel["go"].add(go_package(root, source))
            elif lang == "ts":
                sel["ts"].add(source[len("ts/"):])
            else:
                _, crate, _, test = source.split("/")
                sel["rust_tests"].add(crate + ":" + test[: -len(".rs")])
    return sel


def plan(root, files, base, base_allowlist, cll=CLL):
    """The commands for a change, as (argv, directory relative to root)."""
    under = lambda *prefixes: any(f.startswith(prefixes) for f in files)
    sel = select(root, files)
    steps = [
        step([".github/scripts/check_dco.sh", base, "HEAD"]),
        step(["python3", ".github/changelog_fragments.py", "check"]),
        step(uv([], "python", ".github/neutrality_scan.py", "--deps", ".", "--base-allowlist", base_allowlist)),
    ]
    steps += [step(["bash", "-n", f]) for f in files if f.endswith(".sh") and (root / f).is_file()]

    python_all, python_tests = sel["python_all"], sorted(sel["python"])
    python = bool(python_all or python_tests)
    go = bool(sel["go"])
    ts = bool(sel["ts_all"] or sel["ts"] or under("ts/"))
    rust = bool(sel["rust_all"] or sel["rust"] or sel["rust_tests"])
    if python or go or ts or rust or under(".github/"):
        steps.append(cll_step("fetch", cll + "/src"))
    if go:
        steps.append(cll_step("go", cll + "/src", cll + "/go"))

    if under(".github/"):
        steps += [
            step(uv([], "python", ".github/neutrality_scan.py", "--self-test")),
            step(uv(py_env("python[dev,transparent,anchor]", cll),
                    "python", "-m", "pytest", "-q", ".github/test_leak_lint.py", ".github/test_neutrality_scan.py",
                    ".github/test_release.py")),
            step(["python3", "-m", "unittest", "-v", "test_changelog_fragments"], ".github"),
        ]
    # The index job runs these tests with the index check, so a change that
    # triggers one triggers the other: a vectors-only change can break a test
    # that reads VECTORS.md (#1027).
    if under("scripts/", "vectors/", "provenance-mode-vectors/", "VECTORS.md"):
        steps.append(step(uv(["--with", "pytest"], "python", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                             *sorted(p.relative_to(root).as_posix() for p in root.glob("scripts/test_*.py")))))
        steps.append(step(["python3", "scripts/check_vector_index.py"]))
    if under("spec/", "vectors/", "VECTORS.md", "scripts/"):
        steps.append(step(["python3", "scripts/check_moved_to_company.py"]))
    if under("schemas/", "vectors/", "docs/interop/ucp-extension", "docs/interop/acp-extension"):
        steps += [step(uv(SCHEMA_ENV, "python", p.relative_to(root).as_posix()))
                  for p in sorted(root.glob("schemas/check_*_examples.py"))]
    if under("spec/"):
        steps += [step(["python3", *check], "spec") for check in SPEC_CHECKS]

    if python:
        # ruff reads the whole tree; the import fails loudly when CLL or jsonschema is missing.
        # The command runs in python/, so a relative snapshot path starts there.
        env = py_env(".[dev,transparent,anchor]", cll if os.path.isabs(cll) else "../" + cll)
        steps += [
            step(uv(env, "python", "-c", "import cll.checkpoint, cll.checkpoint.index, jsonschema"), "python"),
            step(uv(env, "python", "-m", "ruff", "check", "."), "python"),
            step(uv(env, "python", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                    *([] if python_all else python_tests)), "python"),
        ]

    if go:
        packages = ["./..."] if "./..." in sel["go"] else sorted(sel["go"])
        steps += [
            # gofmt exits 0 when it lists files, so both are checked.
            step(["bash", "-c", 'out="$(gofmt -l .)" || exit 1; [ -z "$out" ] || { echo "$out"; exit 1; }'], "go"),
            step(["go", "vet", "./..."], "go"),
            step(["go", "test", "-count=1", *packages], "go"),
            step(["go", "test", "-count=1", "-race", *packages], "go"),
        ]

    if ts:
        # Prettier also reads ts/'s Markdown.
        steps += [
            step(["npm", "ci", "--ignore-scripts"], "ts"),
            cll_step("ts-pack", cll + "/src", cll + "/ts"),
            cll_step("ts-install", cll + "/ts"),
            step(["npm", "run", "format:check"], "ts"),
            step(["npm", "run", "typecheck"], "ts"),
        ]
        if sel["ts_all"]:
            steps.append(step(["npm", "test"], "ts"))
        elif sel["ts"]:
            steps.append(step(["npx", "vitest", "related", "--run", *sorted(sel["ts"])], "ts"))

    if rust:
        steps.append(cll_step("rust-on", cll + "/src"))
        steps.append(step(["cargo", "fmt", "--check"], "rust"))
        packages = [["--workspace"]] if sel["rust_all"] else [["-p", crate] for crate in sorted(sel["rust"])]
        for package in packages:
            steps += [
                step(["cargo", "clippy", "--locked", *package, "--all-targets", "--all-features", "--", "-D", "warnings"], "rust"),
                step(["cargo", "test", "--locked", *package, "--all-features"], "rust"),
            ]
        for selector in sorted(sel["rust_tests"]):
            crate, test = selector.split(":")
            if not sel["rust_all"] and crate not in sel["rust"]:
                steps.append(step(["cargo", "test", "--locked", "-p", crate, "--all-features", "--test", test], "rust"))
    return steps


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, check=True, stdout=subprocess.PIPE).stdout


def changed_files(root, base):
    out = git(root, "diff", "--name-only", "--no-renames", "-z", base, "HEAD", "--")
    return [os.fsdecode(name) for name in out.split(b"\0") if name]


def tests_base(root, base):
    """Where the changes that choose the tests start: ASG_CHECK_BASE's commit
    when it is set, else `base`. None when HEAD does not descend from it."""
    passed = os.environ.get("ASG_CHECK_BASE")
    if not passed:
        return base
    try:
        commit = git(root, "rev-parse", "--verify", "-q", passed + "^{commit}").decode().strip()
        git(root, "merge-base", "--is-ancestor", commit, "HEAD")
    except subprocess.CalledProcessError:
        return None
    return commit


def main(argv):
    listing = "--list" in argv
    args = [a for a in argv if a != "--list"]
    if len(args) > 1 or any(a.startswith("-") for a in args):
        print("usage: check_touched.py [--list] [base]", file=sys.stderr)
        return 2
    base = args[0] if args else git(ROOT, "merge-base", "origin/main", "HEAD").decode().strip()
    # The dependency allowlist is compared with the base branch's copy, as CI does.
    allowlist = git(ROOT, "show", (args[0] if args else "origin/main") + ":.github/neutrality-dependencies.json")
    since = base if args else tests_base(ROOT, base)
    if since is None:
        print("check_touched: ASG_CHECK_BASE=%s is not a commit HEAD descends from" % os.environ["ASG_CHECK_BASE"], file=sys.stderr)
        return 1
    files = changed_files(ROOT, since)
    env = dict(os.environ, GOWORK="off")
    env.pop("AAC_WRITE_VECTORS", None)  # set, tests rewrite committed vectors
    with tempfile.TemporaryDirectory() as tmp:
        allowlist_path = os.path.join(tmp, "neutrality-dependencies.json")
        Path(allowlist_path).write_bytes(allowlist)
        cll = os.path.realpath(os.path.join(tmp, "cll"))
        steps = plan(ROOT, files, base, allowlist_path, cll)
        print("check_touched: %d changed files since %s" % (len(files), since), flush=True)
        patched = False
        try:
            for command, cwd in steps:
                print("+ (%s) %s" % (cwd, " ".join(shlex.quote(a) for a in command)), flush=True)
                if listing:
                    continue
                status = subprocess.run(command, cwd=ROOT / cwd, env=env, stdin=subprocess.DEVNULL).returncode
                if status != 0:
                    print("check_touched: FAILED (exit %d): %s" % (status, " ".join(command)), file=sys.stderr)
                    return 1
                if command[:3] == ["python3", "scripts/cll_source.py", "go"]:
                    # Every later go command builds against the snapshot.
                    env["GOFLAGS"] = "-modfile=%s/go/go.mod" % cll
                patched = patched or command[:3] == ["python3", "scripts/cll_source.py", "rust-on"]
        finally:
            if patched:
                subprocess.run(["python3", "scripts/cll_source.py", "rust-off"], cwd=ROOT, check=True)
    if not listing:
        print("check_touched: passed; the full suite runs on the pull request's CI")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
