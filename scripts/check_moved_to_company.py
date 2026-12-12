#!/usr/bin/env python3
"""Fail if a spec or vector set that moved to the company home is back in this repository.

Steven ruled on 2026-12-09 (issue #853) that specs outside the AAIF proposal live at the
company spec home, not here. This check keeps three things true on main:

1. none of the moved spec files or vector sets exists in the tree;
2. `scripts/vector_sets.json` and `VECTORS.md` index none of the moved sets;
3. no donated document (`spec/**.md` other than the Internet-Drafts) names a moved spec
   unless the line says it is held at the company home ("company copy" or "company-held"),
   so no donated spec has a normative reference into a file that is gone.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

MOVED_SPECS = [
    "contract-report-v1",
    "deal-reconcile-contract-v0",
    "evidence-plan-ir-v0",
    "history-frame-v0",
    "inference-service-history-profile-v0",
    "judge-record-family-v1",
    "judgment-extension-v1",
    "personal-agent-history-outcome-v0",
    "personal-agent-history-profile-v0",
    "presentation-builder-v0",
    "presentation-contract-v0",
    "standard-history-v0",
    "verification-display-v0",
]
MOVED_SPEC_PATHS = ["spec/%s.md" % s for s in MOVED_SPECS] + ["spec/check-verification-display-terms.py"]
# The judge record family's tooling and the schemas no donated validation reads. The close/v1,
# calibration-summary/v1, human-rating/v1 and evaluation-report/v1 schemas stay: donated checks read them.
MOVED_FILES = [
    "python/scripts/generate_personal_history_basic_v0_vectors.py",
    "python/scripts/history_frame.py",
    "python/tests/test_history_frame_docs_dir.py",
    "python/tests/test_personal_history_basic_v0_vectors.py",
    "go/personalhistory/vectors_test.go",
    "spec/history-frame",
    "schemas/_judge_types.py",
    "schemas/check_judge_record_examples.py",
    "schemas/generate_judge_examples.py",
    "schemas/judge/adjudication-response-v1.json",
    "schemas/judge/adjudication-v1.json",
    "schemas/judge/contract-compile-v1.json",
    "schemas/judge/sample-manifest-v1.json",
]
MOVED_VECTOR_SETS = [
    "card-registration-v0",
    "deal-reconcile-v0",
    "evidence-dataset",
    "history-frame-v0",
    "inference-service-history-v0",
    "inference-service-history-v0-interop-v1",
    "inference-service-history-v1",
    "inference-service-history-v2",
    "inference-service-history-v2-base",
    "inference-service-history-verdicts-v0",
    "judge",
    "judgment",
    "personal-history-basic-v0",
    "personal-history-outcome-v0",
    "standard-history-reader",
    "standard-history-v0",
    "viewer-core-text",
]
HELD_AT_COMPANY = re.compile(r"company copy|company-held|company home", re.IGNORECASE)


# Registry rows whose only definition left with a moved spec.
MOVED_REGISTRY_ROWS = re.compile(r"^\| `(standard_history/\d+|adjudicated\([^`]*\))` \|", re.MULTILINE)


def problems(root=ROOT):
    out = []
    for rel in MOVED_SPEC_PATHS + MOVED_FILES + ["vectors/%s" % s for s in MOVED_VECTOR_SETS]:
        if (root / rel).exists():
            out.append("%s moved to the company home but is still here" % rel)
    mapping = json.loads((root / "scripts/vector_sets.json").read_text(encoding="utf-8"))
    index = (root / "VECTORS.md").read_text(encoding="utf-8")
    for s in MOVED_VECTOR_SETS:
        if "vectors/%s/" % s in mapping:
            out.append("scripts/vector_sets.json still maps vectors/%s/" % s)
        if "`vectors/%s/`" % s in index:
            out.append("VECTORS.md still indexes vectors/%s/" % s)
    pattern = re.compile(r"(?<![\w-])(%s)\.md" % "|".join(map(re.escape, MOVED_SPECS)))
    link = re.compile(r"\]\(<?(?:\.\./|\./)*(?:spec/)?(?:%s)\.md" % "|".join(map(re.escape, MOVED_SPECS)))
    for path in sorted((root / "spec").rglob("*.md")):
        if path.name.startswith("draft-"):
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if link.search(line):
                out.append("%s:%d links to a moved spec, which is not in this repository" % (path.relative_to(root), n))
            elif pattern.search(line) and not HELD_AT_COMPANY.search(line):
                out.append("%s:%d names a moved spec without saying it is company-held" % (path.relative_to(root), n))
    registry = root / "spec/REGISTRY.md"
    if registry.exists():
        for token in MOVED_REGISTRY_ROWS.findall(registry.read_text(encoding="utf-8")):
            out.append("spec/REGISTRY.md still has the row for %s, defined only at the company home" % token)
    return out


def main():
    found = problems()
    for line in found:
        print(line)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
