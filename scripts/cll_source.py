#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test against one source snapshot of checkpointed-local-log.

CI and the local checks run this repository's tests against checkpointed-local-log
at one commit, resolved once per run: ``DEFAULT_REF`` below, or the ref given with ``--ref``
or ``CLL_REF``. The published manifests keep their released pins; release jobs
do not use this script.

    cll_source.py [--ref REF] resolve          print the commit REF names now
    cll_source.py [--ref REF] fetch DIR        check that commit out into DIR
    cll_source.py python SRC PYTHON            install SRC's Python package into PYTHON
    cll_source.py go SRC OUT                   print GOFLAGS that build the Go module from SRC
    cll_source.py ts-pack SRC OUT              pack SRC's npm package into OUT, print the tarball
    cll_source.py ts-install TARBALL           install it (or the one in a directory) into ts/, after `npm ci`
    cll_source.py rust-on SRC                  build the Rust workspace from SRC
    cll_source.py rust-off                     undo rust-on

``rust-on`` writes an uncommitted ``.cargo/config.toml`` and updates
``rust/Cargo.lock``; ``rust-off`` removes the one and restores the other.
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = "https://github.com/action-state-group/checkpointed-local-log.git"
# "main", except while this repository needs one commit: one that is only on a
# checkpointed-local-log branch, or the last one its Cargo.toml requirements
# accept.
# Now: its main before checkpointed-local-log#459, which no longer verifies the
# draft -01 checkpoints vectors here still carry.
# Lifting it: https://github.com/action-state-group/agent-action-capsule/issues/1198
DEFAULT_REF = "0ce5a320efef1882250b39aed44ac28226c11d05"
GO_MODULE = "github.com/action-state-group/checkpointed-local-log/go"
CRATE = "checkpointed-local-log"
CARGO_CONFIG = ROOT / ".cargo" / "config.toml"
LOCK = ROOT / "rust" / "Cargo.lock"
LOCK_BACKUP = ROOT / ".cargo" / "Cargo.lock.before-cll"
PATCH = "[patch.crates-io]\n%s = " % CRATE
# npm's codes for a network that failed, the only failures worth a second `npm ci`.
# Read from npm's own `code` line only: the same words appear in log paths and package names.
NETWORK = re.compile(r"(?m)^npm (?:error|ERR!) code (ECONNRESET|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|ENOTFOUND|ENETUNREACH|ERR_SOCKET_TIMEOUT|E50[234])$")


class Failed(Exception):
    pass


def run(step, argv, cwd=ROOT, env=None):
    """Run a command, returning its stdout; a failure names the step."""
    try:
        done = subprocess.run(
            [str(a) for a in argv], cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, universal_newlines=True,
        )
    except OSError as err:
        raise Failed("%s: %s" % (step, err))
    if done.returncode != 0:
        raise Failed("%s: exit %d from %s\n%s" % (step, done.returncode, " ".join(map(str, argv)), done.stdout))
    return done.stdout


def npm_ci(step, cwd):
    """`npm ci`, printing what npm said when it fails, and once more when the network is what failed."""
    for attempt in (1, 2):
        try:
            done = subprocess.run(
                ["npm", "ci", "--loglevel=error", "--no-audit", "--no-fund"], cwd=str(cwd), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
            )
        except OSError as err:
            raise Failed("%s: %s" % (step, err))
        if done.returncode == 0:
            return
        said = "%s: exit %d from npm ci\n%s" % (step, done.returncode, done.stdout)
        if attempt == 2 or not NETWORK.search(done.stdout):
            raise Failed(said)
        print("cll_source: %s\ncll_source: a network error, trying once more" % said, file=sys.stderr, flush=True)


def say(sha):
    print("cll_source: checkpointed-local-log %s %s" % (REPOSITORY, sha), file=sys.stderr, flush=True)


def resolve(ref):
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        sha = ref
    else:
        out = run("resolving %s of %s" % (ref, REPOSITORY), ["git", "ls-remote", REPOSITORY, "refs/heads/" + ref])
        if not out.strip():
            raise Failed("resolving %s of %s: no such branch" % (ref, REPOSITORY))
        sha = out.split()[0]
    say(sha)
    return sha


def fetch(ref, dest):
    sha = resolve(ref)
    dest = Path(dest).resolve()
    if dest.exists() and any(dest.iterdir()):
        raise Failed("fetching checkpointed-local-log: %s is not empty" % dest)
    dest.mkdir(parents=True, exist_ok=True)
    run("initializing %s" % dest, ["git", "init", "-q"], cwd=dest)
    run("fetching %s" % sha, ["git", "fetch", "-q", "--depth", "1", REPOSITORY, sha], cwd=dest)
    run("checking out %s" % sha, ["git", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=dest)
    got = run("reading the checkout", ["git", "rev-parse", "HEAD"], cwd=dest).strip()
    if got != sha:
        raise Failed("checking out %s: got %s" % (sha, got))


def python_install(src, python):
    package = Path(src).resolve() / "python"
    pip = ["uv", "pip", "install", "--python", python] if shutil.which("uv") else [python, "-m", "pip", "install"]
    # Twice: the first brings the snapshot's dependencies, the second replaces
    # an installed release that has the same version number.
    run("installing the Python snapshot", pip + ["-q", package])
    reinstall = ["--reinstall-package", CRATE] if pip[0] == "uv" else ["--force-reinstall", "--no-deps"]
    run("reinstalling the Python snapshot", pip + ["-q"] + reinstall + [package])
    check = (
        "import importlib.metadata as m, json;"
        "print(json.loads(m.distribution('checkpointed-local-log').read_text('direct_url.json'))['url'])"
    )
    url = run("reading the installed Python package", [python, "-c", check]).strip()
    if url != package.as_uri():
        raise Failed("installing the Python snapshot: %s is installed, not %s" % (url, package.as_uri()))


def go_flags(src, out):
    module = Path(src).resolve() / "go"
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    modfile = out / "go.mod"
    shutil.copyfile(ROOT / "go" / "go.mod", modfile)
    shutil.copyfile(ROOT / "go" / "go.sum", out / "go.sum")
    env = dict(os.environ, GOWORK="off", GOFLAGS="")
    flag = "-modfile=%s" % modfile
    go = ROOT / "go"
    run("replacing the Go module", ["go", "mod", "edit", flag, "-replace=%s=%s" % (GO_MODULE, module)], cwd=go, env=env)
    run("tidying the temporary go.mod", ["go", "mod", "tidy", flag], cwd=go, env=env)
    used = run("reading the Go module in use", ["go", "list", flag, "-m", "-f", "{{.Dir}}", GO_MODULE], cwd=go, env=env)
    if Path(used.strip()).resolve() != module:
        raise Failed("replacing the Go module: the build uses %s, not %s" % (used.strip(), module))
    print(flag)


def ts_pack(src, out):
    package = Path(src).resolve() / "ts"
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    npm_ci("installing the TypeScript snapshot's dependencies", package)
    run("building the TypeScript snapshot", ["npm", "run", "--silent", "build"], cwd=package)
    run("packing the TypeScript snapshot", ["npm", "pack", "--silent", "--pack-destination", out], cwd=package)
    tarballs = sorted(out.glob("action-state-group-cll-*.tgz"))
    if len(tarballs) != 1:
        raise Failed("packing the TypeScript snapshot: expected one tarball in %s, found %d" % (out, len(tarballs)))
    print(tarballs[0])


def ts_install(tarball):
    tarball = Path(tarball).resolve()
    if tarball.is_dir():
        found = sorted(tarball.glob("action-state-group-cll-*.tgz"))
        if len(found) != 1:
            raise Failed("installing the TypeScript snapshot: expected one tarball in %s" % tarball)
        tarball = found[0]
    ts = ROOT / "ts"
    run("installing the TypeScript snapshot",
        ["npm", "install", "--no-save", "--no-audit", "--no-fund", "--legacy-peer-deps", tarball], cwd=ts)
    installed = ts / "node_modules" / "@action-state-group" / "cll"
    with tarfile.open(tarball) as archive:
        packed = archive.extractfile("package/dist/index.js").read()
    if (installed / "dist" / "index.js").read_bytes() != packed:
        raise Failed("installing the TypeScript snapshot: ts/node_modules does not hold %s" % tarball)


def rust_on(src):
    crate = Path(src).resolve() / "rust" / CRATE
    if CARGO_CONFIG.exists() or LOCK_BACKUP.exists():
        raise Failed("patching the Rust workspace: %s exists; run rust-off first" % CARGO_CONFIG.parent)
    CARGO_CONFIG.parent.mkdir(exist_ok=True)
    # Creating the config claims the workspace: a second run fails here, before
    # it reads a lock file the first may have changed. It appears only
    # complete, so rust-off always recognises it.
    draft = CARGO_CONFIG.with_name("%s.%d" % (CARGO_CONFIG.name, os.getpid()))
    draft.write_text("%s{ path = %s }\n" % (PATCH, json.dumps(str(crate))))
    try:
        os.link(draft, CARGO_CONFIG)
    except FileExistsError:
        raise Failed("patching the Rust workspace: %s exists; run rust-off first" % CARGO_CONFIG)
    finally:
        draft.unlink()
    try:
        # rust-off restores whatever holds this name, so it appears only complete.
        partial = LOCK_BACKUP.with_name(LOCK_BACKUP.name + ".part")
        shutil.copyfile(LOCK, partial)
        os.replace(partial, LOCK_BACKUP)
        run("updating the lock file for the snapshot", ["cargo", "update", "-q", "-p", CRATE], cwd=ROOT / "rust")
        metadata = json.loads(run(
            "reading the resolved crates", ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"], cwd=ROOT / "rust"))
        used = [Path(p["manifest_path"]).resolve().parent for p in metadata["packages"] if p["name"] == CRATE]
        if used != [crate]:
            raise Failed("patching the Rust workspace: the build uses %s, not %s" % (used, crate))
    except BaseException:
        rust_off()
        raise


def rust_off():
    if LOCK_BACKUP.exists():
        shutil.copyfile(LOCK_BACKUP, LOCK)
        LOCK_BACKUP.unlink()
    # Only a config rust-on wrote; released last, after the lock file is back.
    if CARGO_CONFIG.exists() and CARGO_CONFIG.read_text().startswith(PATCH):
        CARGO_CONFIG.unlink()
        if not any(CARGO_CONFIG.parent.iterdir()):
            CARGO_CONFIG.parent.rmdir()


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ref", default=os.environ.get("CLL_REF") or DEFAULT_REF)
    parser.add_argument(
        "command", choices=["resolve", "fetch", "python", "go", "ts-pack", "ts-install", "rust-on", "rust-off"])
    parser.add_argument("args", nargs="*")
    options = parser.parse_args(argv)
    commands = {
        "resolve": (0, lambda: print(resolve(options.ref))),
        "fetch": (1, lambda dest: fetch(options.ref, dest)),
        "python": (2, python_install),
        "go": (2, go_flags),
        "ts-pack": (2, ts_pack),
        "ts-install": (1, ts_install),
        "rust-on": (1, rust_on),
        "rust-off": (0, rust_off),
    }
    count, command = commands[options.command]
    if len(options.args) != count:
        parser.error("%s takes %d argument(s)" % (options.command, count))
    try:
        command(*options.args)
    except Failed as err:
        print("cll_source: FAILED at %s" % err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
