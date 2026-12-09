import importlib.util
import json
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("check_moved_to_company", os.path.join(HERE, "check_moved_to_company.py"))
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


def copy_tree(tmp_path):
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    shutil.copy(os.path.join(check.ROOT, "scripts/vector_sets.json"), root / "scripts")
    shutil.copy(os.path.join(check.ROOT, "VECTORS.md"), root)
    shutil.copytree(os.path.join(check.ROOT, "spec"), root / "spec", ignore=shutil.ignore_patterns("draft-*"))
    return root


def test_committed_tree_has_nothing_moved():
    assert check.problems() == []


def test_a_moved_spec_file_is_reported(tmp_path):
    root = copy_tree(tmp_path)
    (root / "spec/standard-history-v0.md").write_text("x\n")
    assert any("spec/standard-history-v0.md" in p for p in check.problems(root))


def test_a_moved_vector_set_is_reported(tmp_path):
    root = copy_tree(tmp_path)
    (root / "vectors/judgment").mkdir(parents=True)
    assert any("vectors/judgment" in p for p in check.problems(root))


def test_index_entries_are_reported(tmp_path):
    root = copy_tree(tmp_path)
    (root / "VECTORS.md").write_text("| `vectors/standard-history-v0/` | x | 1 |\n")
    assert any("VECTORS.md still indexes" in p for p in check.problems(root))


def test_reference_needs_a_company_marker(tmp_path):
    root = copy_tree(tmp_path)
    (root / "spec/x.md").write_text("see `spec/evidence-plan-ir-v0.md` section 4\n")
    assert any("spec/x.md:1" in p for p in check.problems(root))
    (root / "spec/x.md").write_text("see the company copy of `evidence-plan-ir-v0.md`\n")
    assert not any("spec/x.md" in p for p in check.problems(root))


def test_a_local_link_to_a_moved_spec_is_reported_even_with_a_marker(tmp_path):
    root = copy_tree(tmp_path)
    (root / "spec/x.md").write_text("company copy: [Plan](evidence-plan-ir-v0.md)\n")
    assert any("spec/x.md:1 links to a moved spec" in p for p in check.problems(root))
    (root / "spec/x.md").write_text("company copy: [Plan](<evidence-plan-ir-v0.md>)\n")
    assert any("spec/x.md:1 links to a moved spec" in p for p in check.problems(root))


def test_vector_sets_mapping_entry_is_reported(tmp_path):
    root = copy_tree(tmp_path)
    mapping = json.loads((root / "scripts/vector_sets.json").read_text())
    mapping["vectors/standard-history-v0/"] = {}
    (root / "scripts/vector_sets.json").write_text(json.dumps(mapping))
    assert any("vector_sets.json still maps vectors/standard-history-v0/" in p for p in check.problems(root))


def test_a_moved_registry_row_is_reported(tmp_path):
    root = copy_tree(tmp_path)
    with open(root / "spec/REGISTRY.md", "a", encoding="utf-8") as f:
        f.write("| `standard_history/5` | x |\n| `adjudicated(outcome, judge, pack)` | x |\n")
    found = check.problems(root)
    assert any("standard_history/5" in p for p in found) and any("adjudicated(" in p for p in found)
