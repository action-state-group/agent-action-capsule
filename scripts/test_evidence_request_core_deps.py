"""Tests for scripts/evidence-request-core-deps.sh with a stub cargo on PATH."""
import os
import stat
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "evidence-request-core-deps.sh")


def run(tmp_path, tree, status=0):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (tmp_path / "tree.txt").write_text(tree, encoding="utf-8")
    cargo = bin_dir / "cargo"
    # The stub records its arguments and prints the canned cargo tree output.
    cargo.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" > "{tmp_path / "args.txt"}"\n'
        f'cat "{tmp_path / "tree.txt"}"\n'
        f"exit {status}\n",
        encoding="utf-8",
    )
    cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR)
    env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return subprocess.run([SCRIPT], check=False, env=env, capture_output=True, text=True)


def test_checkout_path_naming_the_crate_passes(tmp_path):
    tree = (
        "evidence-request v0.8.1 (/home/dev/checkpointed-local-log/aac/rust/evidence-request)\n"
        "base64 v0.22.1\n"
    )
    result = run(tmp_path, tree)
    assert result.returncode == 0, result.stderr
    args = (tmp_path / "args.txt").read_text(encoding="utf-8").split("\n")
    assert ["--prefix", "none", "--format", "{p}"] == args[args.index("--prefix"):args.index("--prefix") + 4]


def test_real_dependency_fails(tmp_path):
    tree = (
        "evidence-request v0.8.1 (/home/dev/aac/rust/evidence-request)\n"
        "checkpointed-local-log v0.6.0\n"
    )
    result = run(tmp_path, tree)
    assert result.returncode == 1
    assert "depends on checkpointed-local-log" in result.stderr


def test_cargo_failure_fails(tmp_path):
    result = run(tmp_path, "", status=101)
    assert result.returncode != 0
