# AGENTS.md

How to build, test and change this repository: the Agent Action Capsule
Internet-Draft (`spec/`), its normative Python reference (`python/`), the
conforming Go (`go/`), TypeScript (`ts/`) and Rust
(`rust/agent-action-capsule/`, with the `rust/evidence-request/` and
`rust/evidence-result/` crates)
implementations, and the conformance vectors (`vectors/`,
`provenance-mode-vectors/`). It is written for coding agents and new
contributors alike.

Licensing, the DCO, scope discipline and the changelog rules are in
[CONTRIBUTING.md](CONTRIBUTING.md); read it before your first change. Releases
follow [RELEASING.md](RELEASING.md).

## Prerequisites

| Tree | Needs | CI uses |
| --- | --- | --- |
| `python/` | Python 3.9 or newer | 3.9 and 3.12 |
| `go/` | the Go version in `go/go.mod` | the same |
| `ts/` | Node.js 20 or newer, npm | Node 22 |
| `rust/` | the current stable Rust, with rustfmt and clippy | current stable |
| `spec/` | Ruby's `gem`, Python 3 | Ruby 3.3, Python 3.12 |

CI uses the current stable Rust, so run `rustup update stable` first if yours is
older. [`scripts/check_touched.py`](scripts/check_touched.py) and
[`scripts/check.sh`](scripts/check.sh) also need
[uv](https://docs.astral.sh/uv/) to create their Python environments.

## Before every push

```bash
python3 scripts/check_touched.py
```

It runs lint, vet, format and the tests your change touches, taking the change
to be every commit since the merge base with `origin/main`: the DCO, changelog
fragment and dependency allowlist checks always; Go tests, also under `-race`,
for the touched packages; the Python suite when library code changes, else the
touched test files; the related TypeScript tests; the touched Rust crates; and
the tests that read a changed vector set, schema or document. With
`ASG_CHECK_BASE` set to a commit your branch descends from, only the files
changed since that commit choose the tests. `--list` prints
the commands without running them. `.asg-local-check` names this command.

The full suite runs on the pull request's CI, whose workflows run on every pull
request whatever files it changes. Merge only when it is green. To run all of it
locally instead:

```bash
scripts/check.sh
```

It runs every workflow in parallel lanes (about 5 minutes on an Apple-silicon
Mac). It regenerates `vectors/`, `provenance-mode-vectors/` and
`go/go.mod`/`go.sum`, so it refuses to start while those have uncommitted
changes. The neutrality and leak-lint content scans run only when their term
lists are set as `NEUTRALITY_TERMS` and `LEAK_LINT_TERMS`; without them it says
so and CI runs them.

Exceptions: the checks that use UCP's own validator need inputs
`scripts/check.sh` does not install, and skip without them.
`schemas/check_ucp_extension_examples.py` skips checks 2 and 4 without
`ucp-schema` 1.4.1 (`UCP_SCHEMA` or `PATH`), and the validator cases in
`python/tests/test_ucp_adapter_vectors.py` skip without `ucp-schema` on `PATH`
and `UCP_SCHEMAS` set to UCP's `source/schemas` at the `ucp_commit` in
`vectors/adapters/ucp/cases.json` (see that directory's README). Supply those
inputs to run them here; CI's `UCP_SCHEMA_REQUIRED=1` makes the extension
checker fail instead of skip.
Also not run: `conformance.yml`'s `typescript-mldsa` job (Node 24,
`AAC_REQUIRE_MLDSA=1`); `scripts/check.sh` runs TypeScript on Node 22 only, and
skips `spec.yml`'s non-blocking `idnits` step. Nor `python.yml`'s
`capsule-evidence` job, which runs capsule-evidence's Python tests on a pull
request that changes `python/`. A change that breaks them on purpose needs a
capsule-evidence branch that takes it, named in the pull request's description
on a line of its own: `capsule-evidence: <branch>`.

## Build and test one tree

Tests run against a source snapshot of checkpointed-local-log, not a release,
in CI and locally ([`scripts/cll_source.py`](scripts/cll_source.py), which
prints the commit it takes). `scripts/check_touched.py` and `scripts/check.sh`
do this themselves. For the blocks below, fetch it once:

```bash
export CLL="$(mktemp -d)/cll"
python3 scripts/cll_source.py fetch "$CLL"
```

Published manifests keep released pins, and the publish workflows test against
those ([RELEASING.md](RELEASING.md)).

Each block starts at the repository root.

**Python** (`python/`, Python 3.9 compatible):

```bash
cd python
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev,transparent,anchor]"
pip install jsonschema
python ../scripts/cll_source.py python "$CLL" "$(command -v python)"
python -m ruff check .
python -m pytest -q
python -m pytest -q ../.github/test_leak_lint.py ../.github/test_release.py
```

The pip upgrade matters on an older Python: the editable install needs pip
21.3 or newer. Without `checkpointed-local-log` the Evidence Bundle tests that
need it are skipped, not failed, and without `jsonschema` so are the schema
tests; CI installs both.

**Go** (`go/`, one module):

```bash
cd go
export GOWORK=off
test -z "$(gofmt -l .)"
go mod tidy && git diff --exit-code -- go.mod go.sum
# A temporary go.mod that replaces checkpointed-local-log with the snapshot.
export GOFLAGS="$(python3 ../scripts/cll_source.py go "$CLL" "$CLL-go")"
go vet ./...
go test ./...
go test -race ./...
go run ./cmd/vector_runner/
unset GOFLAGS
```

**TypeScript** (`ts/`, one npm package):

```bash
cd ts
npm ci --ignore-scripts
tgz="$(python3 ../scripts/cll_source.py ts-pack "$CLL" "$CLL-ts")"
python3 ../scripts/cll_source.py ts-install "$tgz"
CLL_PACKAGE="$tgz" npm run check
```

`--ignore-scripts` leaves out the package build, which could fail before the
snapshot replaces the released checkpointed-local-log.

**Rust** (`rust/`, one Cargo workspace):

```bash
cd rust
python3 ../scripts/cll_source.py rust-on "$CLL"
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
python3 ../scripts/cll_source.py rust-off
```

`rust-on` changes `Cargo.lock`; `rust-off` restores it. Do not commit in between.

**Cross-language interlock.** Run the Python, TypeScript and Rust blocks above
first: it uses the Python environment (with `checkpointed-local-log`) and the
TypeScript build in `ts/dist`. Then, from the repository root:

```bash
. python/.venv/bin/activate
python3 scripts/cll_source.py rust-on "$CLL"
GOFLAGS="$(python3 scripts/cll_source.py go "$CLL" "$CLL-go")" scripts/cross-language-interlock.sh
python3 scripts/cll_source.py rust-off
```

It checks that Python, Go, TypeScript and Rust agree on the same inputs.

## Conformance vectors

`vectors/` and `provenance-mode-vectors/` are generated, authoritative and
shared by every implementation. After the Python and TypeScript blocks above,
regenerate them from the repository root:

```bash
. python/.venv/bin/activate
python python/scripts/generate_all_vectors.py
git status --porcelain -- vectors provenance-mode-vectors
```

The second command must print nothing unless you meant to change the corpus.
Vector directories carry `SHA256SUMS` files that CI checks; regenerating
rewrites them. A wire-facing change needs cross-checked evidence and negative
(MUST-reject) vectors, and updates every implementation in the same pull
request.

## Specification

`spec/` holds the drafts as kramdown-rfc Markdown with their built `.xml` and
`.txt`. CI rebuilds the gating draft (`DRAFT` in `spec/Makefile`) and fails if
the build differs from the tracked files. The pinned `xml2rfc` and the spec
checks need Python 3.10 or newer, so the environment is made with uv for 3.12,
as CI uses. Install the toolchain once, then build:

```bash
gem install kramdown-rfc
uv venv --python 3.12 "$HOME/.venvs/x2r"
uv pip install --python "$HOME/.venvs/x2r/bin/python" xml2rfc==3.34.1
. "$HOME/.venvs/x2r/bin/activate"
cd spec
make rebuild
draft=$(sed -n 's/^DRAFT *= *//p' Makefile)
sed -i.orig '/<!-- ##markdown-source:/,/-->/d' "$draft.xml" && rm "$draft.xml.orig"
make check
git status --porcelain .
```

Use `make rebuild`, not a plain `make`: after a clone or checkout, `make` can
judge the `.xml` newer than the `.md` and skip kramdown-rfc (see
`spec/Makefile`). The `sed` line removes the compressed copy of the Markdown
source that kramdown-rfc embeds in the gating draft's `.xml`: the tracked file
is committed without it, and CI ignores it when comparing. The last command
prints nothing unless you changed a draft; commit the rebuilt `.xml` and `.txt`
together with the `.md`. The draft is the
source of truth: when an implementation and the draft disagree, fix the
implementation or raise an erratum.

## Repository checks

- **Neutrality** (`.github/neutrality_scan.py`, `neutrality.yml`). The content
  scan reads a term list that is a repository secret, so you cannot run it
  locally without that list; CI runs it. Two parts need no secret; `scripts/check.sh`
  runs both. They need Python 3.11 or newer, so these commands use uv
  to get 3.12, the version CI uses:

  ```bash
  uv run --no-project --python 3.12 python .github/neutrality_scan.py --self-test
  uv run --no-project --python 3.12 python .github/neutrality_scan.py --deps .
  ```

  The `--deps` command above checks the working tree against its own
  allowlist. CI also checks a pull request against the allowlist on its base
  branch; `scripts/check.sh` does both, with `origin/main`'s copy as the base.

  `--deps` checks that every dependency on an action-state-group repository,
  in any `go.mod`, `Cargo.toml`, `pyproject.toml`, `package.json` or Python
  script's inline metadata, is allowed by
  [`.github/neutrality-dependencies.json`](.github/neutrality-dependencies.json):
  its repository is listed, its package name is mapped to that repository, and
  a Cargo or npm rename's alias is mapped to the package. A pull request is
  checked against that file both on its base branch and in the pull request,
  so adding a dependency or a new name takes two pull requests: first one that
  adds it to the file, then the one that uses it.
- **Leak lint** (`.github/leak_lint.py`, `leak-lint.yml`). Its term list is also
  a secret; its tests use synthetic terms and run with the Python tests above.
- **DCO** (`dco.yml`). Every commit carries a `Signed-off-by:` line
  (`git commit -s`) and no AI co-author trailer. Check your branch with:

  ```bash
  .github/scripts/check_dco.sh origin/main HEAD
  ```

- **Changelog fragments** (`changelog-fragments.yml`). A user-visible change
  adds `changelog.d/<short-name>.md` instead of editing a CHANGELOG; see
  [changelog.d/README.md](changelog.d/README.md). Check with:

  ```bash
  python3 .github/changelog_fragments.py check
  ```

## Rules for changes

- Before adding a new component, page (such as a capsule-viewer page, which
  this repository does not draw; see [ts/README.md](ts/README.md)), pack (such
  as the rendering module's wording pack that
  [spec/REGISTRY.md](spec/REGISTRY.md) names; packs are not kept in this
  repository), format or pin, name the existing one it extends. If none fits, open an issue first and say why: a new kind of thing
  is a significant change and needs the maintainers' agreement
  ([GOVERNANCE.md](GOVERNANCE.md)).
- Pull requests that change `spec/` or `vectors/`, or are used to cut a release
  tag, need at least one review before merge, in addition to every other CI,
  review and approval gate; this grants no release or tag authority.
- One top-level directory per language: `python/` (one package), `go/` (one
  module), `ts/` (one npm package) and `rust/` (one Cargo workspace). In
  `rust/`, `Cargo.toml` is the workspace, each crate is `rust/<crate-name>/`,
  and all crates share `rust/Cargo.lock`. Add a Rust crate as another workspace
  member, never at `rust/` itself or outside it; its `.github/releases.json`
  entry names `rust/<crate-name>/Cargo.toml` and `rust/Cargo.lock`.
- Keep the repository standard-only: no product, tenant or internal content.
  The neutrality and leak-lint checks enforce this in CI.
- Commits use conventional commit messages and a DCO sign-off
  (`git commit -s`).

## Releases

Follow [RELEASING.md](RELEASING.md): run **Release · Prepare**, merge its pull
request, and the Release · Tag workflow tags and publishes. Never create
`python/v*`, `ts/v*` or `crates/*-v*` tags by hand; `go/v*` tags are pushed by
an admin. Do not rename `publish-python.yml`, `publish-ts.yml` or
`publish-rust.yml`: the registries' trusted publishers name them.
`.github/release.py` is shared with other repositories of the same
organization; change it in all of them together.
