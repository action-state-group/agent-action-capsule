#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The full suite, for a manual run; before a push, scripts/check_touched.py is
# enough. Runs locally what CI runs on pull requests and main, every workflow in
# full whatever its paths filter: python.yml, conformance.yml, vectors.yml,
# schemas.yml, spec.yml, vector-index.yml,
# changelog-fragments.yml, publish-python.yml's build job, dco.yml (on the
# commits not yet on origin/main), and neutrality.yml's scanner self-test and
# dependency allowlist job.
# The neutrality and leak-lint scans themselves read their term lists from
# repository secrets; they run here only when NEUTRALITY_TERMS and
# LEAK_LINT_TERMS are set in the environment. Not run: spec.yml's idnits
# (non-gating in CI), and, unless you supply their inputs, the ucp-schema checks AGENTS.md names.
# Tests run against one checkpointed-local-log source snapshot, as in CI
# (scripts/cll_source.py).
# Needs uv (Python 3.9 and
# 3.12), Go, npm (Node 22 comes through npx), the current stable Rust with
# rustfmt and clippy, as CI installs (`rustup update stable` if older), and
# Ruby's gem (kramdown-rfc is installed into a temporary directory).
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"

# The vector generators and `go mod tidy` rewrite these paths and then compare
# them with HEAD, so uncommitted work there would be overwritten or reported
# as drift. Refuse to start until it is committed.
regenerated=(vectors provenance-mode-vectors go/go.mod go/go.sum)
rust_patched=
if [ -n "$(git status --porcelain --untracked-files=all -- "${regenerated[@]}")" ]; then
  git status --short -- "${regenerated[@]}" >&2
  echo "check.sh rewrites ${regenerated[*]}: commit or stash these changes first" >&2
  exit 1
fi
tmp="$(mktemp -d)"
# Each parallel lane runs in its own process group (set -m below), so an
# interrupted or failed run stops every lane and its builds before the
# temporary directory goes away.
lane_pids=()
cleanup() {
  local pid
  for pid in ${lane_pids[@]+"${lane_pids[@]}"}; do
    kill -TERM -- "-$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ -n "$rust_patched" ]; then python3 scripts/cll_source.py rust-off; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# dco.yml, on this branch's commits that origin/main lacks.
if git rev-parse --verify -q origin/main > /dev/null; then
  dco_base="$(git merge-base origin/main HEAD)"
  .github/scripts/check_dco.sh "$dco_base" HEAD
else
  echo "check.sh: no origin/main; DCO check skipped" >&2
fi

# CI runs Node 22. Use it here too, fetched through npx: Playwright's browser
# download in browser-conformance.mjs hangs while unpacking under Node 26.
node22="$(npx -y -p node@22 -c 'dirname "$(command -v node)"' < /dev/null)"
export PATH="$node22:$PATH"
node --version

venv() { # venv <name> <python> <uv pip install args...>
  local name="$1" py="$2"
  shift 2
  uv venv -q -p "$py" "$tmp/$name"
  VIRTUAL_ENV="$tmp/$name" uv pip install -q "$@"
}
unchanged() { # unchanged <path>: a regenerated corpus matches the committed one
  local status
  status="$(git status --porcelain -- "$1")"
  if [ -n "$status" ]; then
    echo "$status"
    git diff --stat -- "$1"
    echo "regeneration does not reproduce the committed $1" >&2
    exit 1
  fi
}

# Lanes run in parallel, each logging to its own file; a failed lane's log is
# printed at the end. Shared inputs are prepared first, serially: the
# editable installs all write python/*.egg-info, and `npm ci` replaces
# ts/node_modules, which later steps read. Steps that rewrite tracked files
# (vector regeneration) run last, alone, so no lane reads a corpus while it is
# rewritten.
lanes() { # lanes <name>...: run lane_<name> functions in parallel
  local name failed=()
  local -a names=() pids=() starts=()
  set -m
  for name in "$@"; do
    # The EXIT trap records when this lane itself ended, pass or fail.
    # shellcheck disable=SC2064
    ( trap "echo \$SECONDS > '$tmp/end.$name'" EXIT; "lane_$name" ) > "$tmp/log.$name" 2>&1 &
    names+=("$name"); pids+=("$!"); starts+=("$SECONDS"); lane_pids+=("$!")
  done
  set +m
  local i end
  for i in "${!pids[@]}"; do
    if wait "${pids[$i]}"; then
      end="$(cat "$tmp/end.${names[$i]}")"
      echo "ok    ${names[$i]} ($((end - starts[i]))s)"
    else
      end="$(cat "$tmp/end.${names[$i]}" 2>/dev/null || echo "$SECONDS")"
      echo "FAIL  ${names[$i]} ($((end - starts[i]))s)"
      failed+=("${names[$i]}")
    fi
  done
  lane_pids=()
  if [ "${#failed[@]}" -gt 0 ]; then
    for name in "${failed[@]}"; do
      echo "===== lane $name log ====="
      cat "$tmp/log.$name"
    done
    exit 1
  fi
}

# Setup, serial.
cll="$(cd "$tmp" && pwd -P)/cll"
python3 scripts/cll_source.py fetch "$cll"
cll_python() { python3 scripts/cll_source.py python "$cll" "$tmp/$1/bin/python"; }
for py in 3.9 3.12; do
  venv "py$py" "$py" -e "python[dev,transparent,anchor]" jsonschema
  cll_python "py$py"
done
venv bundle 3.12 -e "python[dev,bundle]" jsonschema
cll_python bundle
venv schemas 3.12 -e "python[envelope]" jsonschema
venv spec 3.12 "xml2rfc==3.34.1"
venv index 3.12 pytest
venv drift 3.12 -e "python[dev]" jsonschema
venv build 3.12 build twine
gem install --no-document --silent --install-dir "$tmp/gems" kramdown-rfc
(cd ts && npm ci --ignore-scripts)
CLL_PACKAGE="$(python3 scripts/cll_source.py ts-pack "$cll" "$tmp/cll-ts")"
export CLL_PACKAGE
python3 scripts/cll_source.py ts-install "$CLL_PACKAGE"
# Every go command from here builds against the snapshot.
GOFLAGS="$(python3 scripts/cll_source.py go "$cll" "$tmp/cll-go")"
export GOFLAGS
# Cargo knows a path dependency by its path and file times, so a snapshot in a
# new folder would rebuild it and all that uses it. A copy keeps its place from
# run to run, one folder per commit and month. Another run may be building from
# it, so it is put there whole and never replaced, and it goes at 40 days, when
# no run has picked it for more than a week.
rust_snapshots="${XDG_CACHE_HOME:-$HOME/.cache}/aac-check/cll"
cll_sha="$(git -C "$cll" rev-parse HEAD)"
rust_cll="$rust_snapshots/$(date -u +%Y-%m)-$cll_sha"
mkdir -p "$rust_snapshots"
find "$rust_snapshots" -mindepth 1 -maxdepth 1 -mtime +40 -exec rm -rf {} +
if [ ! -e "$rust_cll" ]; then
  partial="$(mktemp -d "$rust_snapshots/.partial.XXXXXX")"
  git clone -q "$cll" "$partial/cll"
  # A rename fails when another run has put its copy there first; use that one.
  python3 -c 'import os, sys; os.rename(*sys.argv[1:])' "$partial/cll" "$rust_cll" 2>/dev/null || [ -d "$rust_cll" ]
  rm -rf "$partial"
fi
same_snapshot() { # same_snapshot <dir>: it holds that commit's files and nothing else
  local head status
  head="$(git -C "$1" rev-parse HEAD)" && [ "$head" = "$cll_sha" ] &&
    status="$(git -C "$1" status --porcelain --ignored --untracked-files=all)" && [ -z "$status" ]
}
if ! same_snapshot "$rust_cll"; then
  echo "check.sh: $rust_cll is not checkpointed-local-log $cll_sha; building from a fresh copy. Delete that folder." >&2
  rust_cll="$cll"
fi
python3 scripts/cll_source.py rust-on "$rust_cll"
rust_patched=1

# python.yml, on Python 3.9 and 3.12.
lane_python() { # lane_python <version>
  local py="$tmp/py$1/bin/python"
  "$py" -c "import cll.checkpoint, cll.checkpoint.index, jsonschema"
  (cd python && "$py" -m ruff check . && "$py" -m pytest -q)
  "$py" -m pytest -q .github/test_leak_lint.py
  "$py" -m pytest -q .github/test_neutrality_scan.py
  "$py" -m pytest -q .github/test_release.py
}
lane_py39() { lane_python 3.9; }
lane_py312() { lane_python 3.12; }

# conformance.yml conformance: the Python reference with the bundle extra.
lane_bundle() {
  "$tmp/bundle/bin/python" -c "import jsonschema"
  (cd python && "$tmp/bundle/bin/python" -m ruff check . && "$tmp/bundle/bin/python" -m pytest -q)
}

# conformance.yml conformance: Go.
lane_go() {
  cd go
  export GOWORK=off
  test -z "$(gofmt -l .)"
  # The committed go.mod, with its exact pin.
  GOFLAGS= go mod tidy
  git diff --exit-code -- go.mod go.sum
  go vet ./...
  go test ./...
  go test -race ./...
  go run ./cmd/vector_runner/
}

# conformance.yml rust-conformance, and conformance's interlock adapter build.
lane_rust() {
  cd rust
  cargo build --locked --features agent-action-capsule/strict --example cross_language
  cargo fmt --check
  cargo clippy --locked --all-targets --all-features -- -D warnings
  cargo clippy --locked --all-targets -- -D warnings
  cargo test --locked --all-features
  cargo test --locked
  for features in "--no-default-features" "--no-default-features --features receipt" "--no-default-features --features cll" "--no-default-features --features acceptance"; do
    # shellcheck disable=SC2086
    cargo clippy --locked -p evidence-request --all-targets $features -- -D warnings
    # shellcheck disable=SC2086
    cargo test --locked -p evidence-request $features
  done
  ../scripts/evidence-request-core-deps.sh
  for features in "--no-default-features --features bundle" "--no-default-features --features strict" "--no-default-features --features settlement" "--no-default-features --features inference-history"; do
    # shellcheck disable=SC2086
    cargo clippy --locked -p agent-action-capsule --all-targets $features -- -D warnings
    # shellcheck disable=SC2086
    cargo test --locked -p agent-action-capsule $features
  done
  cargo test --locked --all-features --features serde_json/preserve_order
}

# conformance.yml conformance (TypeScript) and browser-conformance.
lane_ts() {
  (cd ts && npm run check && npm run build)
  scripts/browser-conformance.mjs
}

# conformance.yml pinned-legacy-format-2-verification, on a clean Python.
lane_legacy() {
  git clone -q "$root" "$tmp/legacy"
  git -C "$tmp/legacy" checkout -q legacy-verify/v0.1.0
  uv venv -q -p 3.12 "$tmp/bare"
  cd "$tmp/legacy"
  export PYTHONPATH="$tmp/legacy/python"
  "$tmp/bare/bin/python" -c 'from agent_action_capsule.cli import main; raise SystemExit(main(["verify", __import__("sys").argv[1], "--json"]))' \
    docs/interop/purchase-example/capsule.json > "$tmp/legacy-format-2-result.json"
  "$tmp/bare/bin/python" - "$tmp/legacy-format-2-result.json" <<'PY'
import json
import sys
from pathlib import Path

result = json.loads(Path(sys.argv[1]).read_text())
capsule = json.loads(Path("docs/interop/purchase-example/capsule.json").read_text())
vector = json.loads(Path("docs/interop/aac-aep-scitt-digest-binding-vector.json").read_text())
expected_id = vector["positive"]["capsule_id"]["hex"]
assert result["ok"] is True
assert result["capsule_id_recomputed"] == capsule["capsule_id"] == expected_id
PY
}

# spec.yml: rebuild the gating draft and compare with the tracked artifacts.
lane_spec() {
  cd spec
  export GEM_HOME="$tmp/gems" GEM_PATH="$tmp/gems" PATH="$tmp/gems/bin:$tmp/spec/bin:$PATH"
  # A copy of the committed reference cache with fresh times, as in CI's new
  # checkout: kramdown-rfc refetches entries older than an hour, and the
  # copy keeps it from rewriting the tracked files.
  cp -R .refcache "$tmp/refcache"
  export KRAMDOWN_REFCACHEDIR="$tmp/refcache"
  DRAFT=$(grep '^DRAFT[[:space:]]*=' Makefile | sed 's/^DRAFT[[:space:]]*=[[:space:]]*//')
  build="$tmp/spec-build"
  mkdir -p "$build"
  kramdown-rfc "$DRAFT.md" > "$build/.draft.v2.xml"
  xml2rfc --v2v3 "$build/.draft.v2.xml" -o "$build/$DRAFT.xml"
  xml2rfc --text --v3 "$build/$DRAFT.xml" -o "$build/$DRAFT.txt"
  strip_xml() {
    sed '/<!-- ##markdown-source:/,/-->/d' | \
    grep -v 'generated by.*kramdown-rfc' | \
    sed 's/<date year="[^"]*" month="[^"]*" day="[^"]*"\/>/<date\/>/g'
  }
  strip_txt() {
    sed \
      -e 's/^Expires: [0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9]/Expires: DATE_NORM/' \
      -e 's/expire on [0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9]/expire on DATE_NORM/' \
      -e 's/Expires [0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9]  *\[Page/Expires DATE_NORM [Page/' \
      -e 's/^\(Intended status:.*[A-Za-z]\)  *[0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9] *$/\1 DATE_NORM/' \
      -e '/^ *[0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9] *$/s/.*/DATE_NORM/' \
      -e '/DATE_NORM/s/  */ /g'
  }
  diff <(strip_xml < "$DRAFT.xml") <(strip_xml < "$build/$DRAFT.xml") \
    || { echo "STALE: $DRAFT.xml is out of date — run 'make' locally and commit"; exit 1; }
  diff <(strip_txt < "$DRAFT.txt") <(strip_txt < "$build/$DRAFT.txt") \
    || { echo "STALE: $DRAFT.txt is out of date — run 'make' locally and commit"; exit 1; }
  grep -q 'version="3"' "$build/$DRAFT.xml"
  "$tmp/spec/bin/python" check_verdict_class_refs.py
}

# schemas.yml, vector-index.yml, changelog-fragments.yml and neutrality.yml's
# scanner self-test and dependency allowlist job: read-only checks.
lane_misc() {
  (cd vectors/evidence-result && shasum -a 256 -c SHA256SUMS)
  "$tmp/schemas/bin/python" schemas/check_evidence_result_examples.py
  "$tmp/schemas/bin/python" schemas/check_evidence_plan_ir_examples.py
  "$tmp/schemas/bin/python" schemas/check_contract_report_examples.py
  "$tmp/schemas/bin/python" schemas/check_evidence_contract_examples.py
  "$tmp/schemas/bin/python" schemas/check_disclosure_policy_examples.py
  (cd vectors/disclosure-policy && shasum -a 256 -c SHA256SUMS)
  # Checks 2 and 4 need ucp-schema 1.4.1 (UCP_SCHEMA or PATH); without it they are reported skipped
  # here, while schemas.yml's ucp-extension job requires it.
  "$tmp/schemas/bin/python" schemas/check_ucp_extension_examples.py
  "$tmp/schemas/bin/python" schemas/check_acp_extension_examples.py
  "$tmp/index/bin/python" scripts/check_vector_index.py
  "$tmp/index/bin/python" scripts/check_moved_to_company.py
  "$tmp/index/bin/python" -m pytest -q scripts/test_check_vector_index.py scripts/test_check_moved_to_company.py scripts/test_run_vectors.py scripts/test_evidence_request_core_deps.py scripts/test_check_touched.py
  "$tmp/index/bin/python" .github/changelog_fragments.py check
  (cd .github && "$tmp/index/bin/python" -m unittest -v test_changelog_fragments)
  "$tmp/index/bin/python" .github/neutrality_scan.py --self-test
  # neutrality.yml's dependencies job: this tree against origin/main's
  # allowlist as the base and its own as the head. Only while origin/main has
  # no allowlist and a scanner without the check (the pull request that adds
  # them) is the head its own base.
  local deps_base
  deps_base="$(git rev-parse --verify 'origin/main^{commit}')"
  if git cat-file -e "$deps_base:.github/neutrality-dependencies.json" 2>/dev/null; then
    git show "$deps_base:.github/neutrality-dependencies.json" > "$tmp/deps-base.json"
    echo "dependency allowlist: base origin/main $deps_base, head $(git rev-parse HEAD) and working tree"
    "$tmp/index/bin/python" .github/neutrality_scan.py --deps . --base-allowlist "$tmp/deps-base.json"
  else
    local probe=0
    git grep -q DEPS_ALLOWLIST_REL "$deps_base" -- .github || probe=$?
    if [ "$probe" -eq 0 ]; then
      echo "dependency allowlist: origin/main $deps_base has the check but no allowlist; restore it" >&2
      exit 1
    elif [ "$probe" -ne 1 ]; then
      echo "dependency allowlist: cannot search origin/main $deps_base (git grep exit $probe)" >&2
      exit 1
    fi
    echo "dependency allowlist: origin/main $deps_base has none yet; the head is its own base"
    "$tmp/index/bin/python" .github/neutrality_scan.py --deps .
  fi
  # neutrality.yml and leak-lint.yml scans, when their secret term lists are
  # in the environment. Matches stay redacted unless the caller opts in with a
  # truthy NEUTRALITY_REVEAL or LEAK_LINT_REVEAL, so a failure log names no term.
  if [ -n "${NEUTRALITY_TERMS:-}" ]; then
    "$tmp/index/bin/python" .github/neutrality_scan.py .
  fi
  if [ -n "${LEAK_LINT_TERMS:-}" ]; then
    "$tmp/index/bin/python" .github/leak_lint.py .
  fi
}

lanes py39 py312 bundle go rust ts legacy spec misc

# The interlocks need the Go, TypeScript and Rust builds above. They run
# python3 from PATH, and each writes only its own temporary folder.
lane_interlock() { PATH="$tmp/bundle/bin:$PATH" scripts/cross-language-interlock.sh; }
lane_request_interlock() { PATH="$tmp/bundle/bin:$PATH" scripts/evidence-request-interlock.sh; }
lane_divergence() { PATH="$tmp/bundle/bin:$PATH" AAC_INTERLOCK_INJECT_CANONICALIZATION_DIVERGENCE=1 scripts/cross-language-interlock.sh; }
lanes interlock request_interlock divergence

# conformance.yml rust-conformance's packaging, as a release builds: the
# committed lock file and the released checkpointed-local-log.
python3 scripts/cll_source.py rust-off
rust_patched=
(
  cd rust
  "$tmp/bundle/bin/python" ../.github/scripts/check_crate_metadata.py agent-action-capsule/Cargo.toml evidence-request/Cargo.toml
  cargo package --locked -p agent-action-capsule
  cargo package --locked --list -p evidence-request
  cargo package --locked -p evidence-request
  cargo publish --locked --dry-run -p evidence-request
)

# vectors.yml: regenerate and require the committed corpus.
"$tmp/bundle/bin/python" python/scripts/generate_all_vectors.py
unchanged vectors
unchanged provenance-mode-vectors

# vectors.yml: the adapter and carrier drift checks.
"$tmp/drift/bin/python" python/scripts/generate_adapter_erc8183_vectors.py
unchanged vectors/adapters/erc-8183
(cd vectors/adapters/erc-8183 && shasum -a 256 -c SHA256SUMS)
(cd python && "$tmp/drift/bin/python" -m pytest -q tests/test_adapter_erc8183_vectors.py)
(cd examples/erc8183-base-sepolia && uv run erc8183_job.py check-vectors)
"$tmp/drift/bin/python" python/scripts/generate_evidence_commitment_carriers_vectors.py
unchanged vectors/adapters/evidence-commitment-carriers
(cd vectors/adapters/evidence-commitment-carriers && shasum -a 256 -c SHA256SUMS)
(cd python && "$tmp/drift/bin/python" -m pytest -q tests/test_evidence_commitment_carriers_vectors.py)
"$tmp/drift/bin/python" python/scripts/generate_nostr_mailbox_vectors.py
unchanged vectors/adapters/nostr-mailbox
(cd vectors/adapters/nostr-mailbox && shasum -a 256 -c SHA256SUMS)
(cd python && "$tmp/drift/bin/python" -m pytest -q tests/test_nostr_mailbox_vectors.py)

# publish-python.yml build. Last: it writes python/build and the egg-info.
(cd python && rm -rf "$tmp/dist" && "$tmp/build/bin/python" -m build --outdir "$tmp/dist" && "$tmp/build/bin/python" -m twine check "$tmp/dist"/*)
# python.yml's README examples step.
"$tmp/build/bin/python" python/scripts/check_readme_examples.py "$tmp"/dist/*.whl
for terms in NEUTRALITY_TERMS LEAK_LINT_TERMS; do
  [ -n "${!terms:-}" ] || echo "check.sh: $terms unset, so its scan was not run here; CI runs it"
done
echo "check.sh: all checks passed (${SECONDS}s)"
