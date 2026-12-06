#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""
check_disclosure_policy_examples.py

Validates the policy files of vectors/disclosure-policy/ against
schemas/disclosure-policy-v1.json, so the schema and the readers (Python, Go,
TypeScript) cannot drift apart unnoticed.

  1. Every policy that parses as JSON and that a reader accepts structurally
     (the cases whose expected result is built, or refused for a reason beyond
     structure) MUST validate.
  2. Every case in STRUCTURE_REFUSED MUST fail the schema: the reader refuses
     it as malformed and the schema says the same.
  3. MUTANT CHECK: with the rule a structural refusal depends on removed from
     the schema in memory, that policy MUST validate, and the restored schema
     MUST reject it again.

Refusals the schema cannot or does not express are listed in BUILD_REFUSED:
a repeated object name, a name outside the registry, text that is not JSON, a
byte order mark, a lone surrogate. Those policies are exercised by the
readers' vector tests.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vectors" / "disclosure-policy"
SCHEMA_PATH = Path(__file__).parent / "disclosure-policy-v1.json"

# case name -> schema rule that rejects it (removed for the mutant check)
STRUCTURE_REFUSED = {
    "neg-unknown-key": lambda s: s.pop("additionalProperties"),
    "neg-unknown-recipient-key": lambda s: s["properties"]["recipients"]["additionalProperties"].pop("additionalProperties"),
    "neg-bad-format-version": lambda s: s["properties"].__setitem__("format_version", {}),
    "neg-empty-recipients": lambda s: s["properties"]["recipients"].pop("minProperties"),
    "neg-duplicate-member-before-ineligible": lambda s: s["properties"]["recipients"]["additionalProperties"]["properties"]["disclose"].pop("uniqueItems"),
    "neg-first-invalid-recipient-in-sorted-order": lambda s: s["properties"]["recipients"]["additionalProperties"]["properties"]["disclose"].pop("uniqueItems"),
    "neg-long-integer-in-disclose": lambda s: s["properties"]["recipients"]["additionalProperties"]["properties"]["disclose"].pop("items"),
    "neg-long-integer-after-ineligible-recipient": lambda s: s["properties"]["recipients"]["additionalProperties"]["properties"]["disclose"].pop("items"),
    "neg-duplicate-member": lambda s: s["properties"]["recipients"]["additionalProperties"]["properties"]["disclose"].pop("uniqueItems"),
}
# Refused by the readers for a reason the schema does not express.
BUILD_REFUSED = {
    "neg-malformed-json",
    "neg-duplicate-then-syntax-error",
    "neg-duplicate-recipient-key",
    "neg-duplicate-root-key",
    "neg-ineligible-member",
    "neg-byte-order-mark",
    "neg-lone-surrogate",
}


def _loads(text: str):
    # An integer stands in as 0: this check only asks which type a value has, and
    # CPython refuses to convert an integer of more than 4,300 digits.
    return json.loads(text, parse_int=lambda _digits: 0)


def _validator(schema: dict):
    try:
        import jsonschema
    except ImportError as exc:  # pragma: no cover - environment problem
        print(f"ERROR: the 'jsonschema' package is required to run this check: {exc}")
        sys.exit(2)
    return jsonschema.Draft202012Validator(schema)


def main() -> int:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = _validator(schema)
    manifest = json.loads((VECTORS / "vectors.json").read_text(encoding="utf-8"))
    findings: list[str] = []
    for item in manifest["cases"]:
        name = item["name"]
        policy = json.loads((VECTORS / name / "input.json").read_text(encoding="utf-8"))["policy"]
        if name in BUILD_REFUSED:
            continue
        valid = validator.is_valid(_loads(policy))
        if name in STRUCTURE_REFUSED:
            if valid:
                findings.append(f"{name}: the schema accepts a policy the readers refuse as malformed")
                continue
            mutant = copy.deepcopy(schema)
            STRUCTURE_REFUSED[name](mutant)
            if not _validator(mutant).is_valid(_loads(policy)):
                findings.append(f"{name}: its schema rule is not load-bearing (still rejected without it)")
        elif not valid:
            findings.append(f"{name}: the schema rejects a policy the readers accept structurally")
    unlisted = {i["name"] for i in manifest["cases"]} & (set(STRUCTURE_REFUSED) | BUILD_REFUSED)
    for stale in (set(STRUCTURE_REFUSED) | BUILD_REFUSED) - unlisted:
        findings.append(f"{stale}: named here but not a vector case")
    if findings:
        print("FAIL")
        for line in findings:
            print(f"  {line}")
        return 1
    print(f"disclosure policy: {len(manifest['cases'])} cases agree with the schema")
    return 0


if __name__ == "__main__":
    sys.exit(main())
