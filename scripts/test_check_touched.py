# SPDX-License-Identifier: Apache-2.0
"""Selection rules of check_touched.py, against this repository's tree."""
import os
import subprocess
from pathlib import Path

import pytest

import check_touched as ct

ROOT = ct.ROOT


def commands(files):
    return [(" ".join(argv), cwd) for argv, cwd in ct.plan(ROOT, files, "BASE", "ALLOW")]


def test_a_python_test_file_runs_alone():
    sel = ct.select(ROOT, ["python/tests/test_canonical.py"])
    assert sel["python"] == {"tests/test_canonical.py"} and not sel["python_all"]


def test_python_library_code_runs_the_whole_suite():
    assert ct.select(ROOT, ["python/agent_action_capsule/canonical.py"])["python_all"]


def test_go_file_selects_its_package_and_module_files_select_all():
    assert ct.select(ROOT, ["go/bundle/bundle.go"])["go"] == {"./bundle"}
    assert ct.select(ROOT, ["go/go.mod"])["go"] == {"./..."}
    assert ct.select(ROOT, ["go/removed_package/x.go"])["go"] == {"./..."}


def test_go_race_runs_on_the_touched_package():
    assert ("go test -count=1 -race ./bundle", "go") in commands(["go/bundle/bundle.go"])


def test_a_vector_set_selects_every_language_that_runs_it():
    sel = ct.select(ROOT, ["vectors/settlement/vectors.json"])
    assert "tests/test_settlement_vectors.py" in sel["python"]
    assert "./settlement" in sel["go"]
    assert "test/settlement-vectors.test.ts" in sel["ts"]
    assert "agent-action-capsule:settlement_vectors" in sel["rust_tests"]
    assert ct.select(ROOT, ["provenance-mode-vectors/x.json"])["go"] == {"./verify"}


def test_a_schema_selects_the_tests_that_read_it():
    sel = ct.select(ROOT, ["schemas/evidence-result-v0.json"])
    assert "./evidenceresult" in sel["go"]
    assert "test/result-root.test.ts" in sel["ts"]


def test_a_document_input_selects_the_test_that_reads_it():
    sel = ct.select(ROOT, ["docs/interop/aac-aep-scitt-digest-binding-vector.json"])
    assert "tests/test_interop_digest_binding.py" in sel["python"]


def test_rust_crate_and_workspace_changes():
    assert ct.select(ROOT, ["rust/evidence-request/src/lib.rs"])["rust"] == {"evidence-request"}
    assert ct.select(ROOT, ["rust/Cargo.lock"])["rust_all"]


def test_plain_documentation_runs_only_the_repository_checks():
    run = commands(["README.md"])
    assert len(run) == 3
    assert any("--base-allowlist ALLOW" in c for c, _ in run)


def test_a_vector_file_selects_readers_the_runner_map_omits():
    sel = ct.select(ROOT, ["vectors/evidence-request/history-card-2.json"])
    assert "test/history-card-2-vectors.test.ts" in sel["ts"]
    assert "evidence-request:history_card_2_vectors" in sel["rust_tests"]
    sel = ct.select(ROOT, ["vectors/bundle/certificate-mode/vectors.json"])
    assert "./bundle" in sel["go"]
    assert "test/bundle-02.test.ts" in sel["ts"]


def test_prose_in_a_code_tree_runs_no_tests():
    run = commands(["go/README.md", "python/README.md", "ts/README.md"])
    assert not any("go test" in c or "pytest" in c or "vitest" in c or c == "npm test" for c, _ in run)
    assert ("npm run format:check", "ts") in run


def test_a_nested_vector_directory_does_not_select_unrelated_tests():
    sel = ct.select(ROOT, ["vectors/pq-mldsa/envelope/vectors.json"])
    assert "tests/test_settlement_library.py" not in sel["python"]
    assert "./envelope" in sel["go"]


def test_python_runs_install_and_require_jsonschema():
    # Without it the schema tests are skipped, not failed.
    for path in ("python/tests/test_canonical.py", "python/agent_action_capsule/canonical.py"):
        run = [c for c, cwd in commands([path]) if cwd == "python"]
        assert any("pytest" in c for c in run) and any(c.endswith("jsonschema") for c in run)
        assert all("--with jsonschema" in c for c in run)


def test_any_vectors_change_checks_the_top_level_sha256sums():
    deleted = "vectors/no-such-set/deleted.json"
    assert not (ROOT / deleted).exists()
    for path in ("vectors/SHA256SUMS", deleted):
        assert any("pytest" in c and "tests/test_vectors_sha256sums.py" in c
                   for c, cwd in commands([path]) if cwd == "python"), path
    other = commands(["provenance-mode-vectors/SHA256SUMS"])
    assert not any("test_vectors_sha256sums" in c for c, _ in other)


def test_tests_run_against_the_cll_snapshot():
    run = [c for c, _ in commands(["rust/evidence-request/src/lib.rs"])]
    fetch = run.index("python3 scripts/cll_source.py fetch CLL/src")
    patch = run.index("python3 scripts/cll_source.py rust-on CLL/src")
    assert fetch < patch < next(i for i, c in enumerate(run) if c.startswith("cargo test"))
    assert ("python3 scripts/cll_source.py go CLL/src CLL/go", ".") in commands(["go/bundle/bundle.go"])
    assert ("python3 scripts/cll_source.py ts-install CLL/ts", ".") in commands(["ts/src/bundle.ts"])


def test_the_cll_snapshot_choice_runs_every_language():
    run = [c for c, _ in commands(["scripts/cll_source.py"])]
    for start in ("go test", "npm test", "cargo test"):
        assert any(c.startswith(start) for c in run), start
    assert any("python -m pytest -q -p no:cacheprovider" in c for c in run)


def test_asg_check_base_narrows_the_selection_but_not_the_whole_branch_gates(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)  # no signing or hooks of this machine's
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    def git(*args):
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.test"]
        return subprocess.run(["git", *identity, *args], cwd=tmp_path, check=True,
                              stdout=subprocess.PIPE, text=True).stdout.strip()

    def commit(name, allowlist=None):
        (tmp_path / name).write_text("x\n")
        if allowlist:
            (tmp_path / ".github/neutrality-dependencies.json").write_text(allowlist)
        git("add", "-A")
        git("commit", "-qm", name)
        return git("rev-parse", "HEAD")

    # The merge base, origin/main and the passed commit each hold their own allowlist.
    git("init", "-q")
    (tmp_path / ".github").mkdir()
    fork = commit("base.txt", "merge base")
    git("update-ref", "refs/remotes/origin/main", commit("moved.txt", "origin/main"))
    git("checkout", "-q", "-b", "work", fork)
    first = commit("first.sh", "passed")
    commit("second.sh")
    monkeypatch.setattr(ct, "ROOT", tmp_path)
    planned = []  # (changed files, the DCO check's base, the allowlist read)
    monkeypatch.setattr(ct, "plan", lambda root, files, base, allowlist, *rest: planned.append(
        ([f for f in files if f.endswith(".sh")], base, Path(allowlist).read_text())) or [])

    monkeypatch.delenv("ASG_CHECK_BASE", raising=False)
    assert ct.main(["--list"]) == 0
    assert planned[-1] == (["first.sh", "second.sh"], fork, "origin/main")

    monkeypatch.setenv("ASG_CHECK_BASE", first)
    assert ct.main(["--list"]) == 0
    assert planned[-1] == (["second.sh"], fork, "origin/main")
    assert "1 changed files since " + first in capsys.readouterr().out

    monkeypatch.setenv("ASG_CHECK_BASE", "0" * 40)
    with pytest.raises(subprocess.CalledProcessError):
        ct.main(["--list"])
    # A base given by hand wins: the variable is not even read.
    assert ct.main(["--list", fork]) == 0
    assert planned[-1] == (["first.sh", "second.sh"], fork, "merge base")
