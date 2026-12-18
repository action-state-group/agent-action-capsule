import importlib.util
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("check_vector_index", os.path.join(HERE, "check_vector_index.py"))
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


def run_with(tmp_path, monkeypatch, text, capsys):
    index = tmp_path / "VECTORS.md"
    index.write_text(text, encoding="utf-8")
    monkeypatch.setattr(check, "INDEX", str(index))
    code = check.main()
    return code, capsys.readouterr().out


def real_index():
    with open(os.path.join(os.path.dirname(HERE), "VECTORS.md"), encoding="utf-8") as f:
        return f.read()


def test_committed_index_passes(tmp_path, monkeypatch, capsys):
    code, out = run_with(tmp_path, monkeypatch, real_index(), capsys)
    assert code == 0, out


def test_missing_row_fails(tmp_path, monkeypatch, capsys):
    text = "\n".join(l for l in real_index().split("\n") if not l.startswith("| `vectors/profiles/`"))
    code, out = run_with(tmp_path, monkeypatch, text, capsys)
    assert code == 1 and "no row for vectors/profiles/" in out


def test_drifted_count_fails(tmp_path, monkeypatch, capsys):
    # Read the capsule row's count so adding a capsule vector does not silently
    # turn this into a no-op replace.
    row = next(l for l in real_index().split("\n") if l.startswith("| `vectors/capsule/`"))
    count = int(re.search(r"\| (\d+) \|$", row).group(1))
    drifted = re.sub(r"\| \d+ \|$", f"| {count - 1} |", row)
    code, out = run_with(tmp_path, monkeypatch, real_index().replace(row, drifted), capsys)
    assert code == 1 and f"{count - 1} cases for vectors/capsule/" in out


def test_duplicate_and_garbled_rows_fail(tmp_path, monkeypatch, capsys):
    row = next(l for l in real_index().split("\n") if l.startswith("| `vectors/profiles/`"))
    code, out = run_with(tmp_path, monkeypatch, real_index().replace(row, row + "\n" + row), capsys)
    assert code == 1 and "twice" in out
    code, out = run_with(tmp_path, monkeypatch, real_index().replace(row, re.sub(r"\| (\d+) \|$", r"| \1a |", row)), capsys)
    assert code == 1 and "no integer case count" in out
