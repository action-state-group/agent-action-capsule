#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Generate ``vectors/cross-language/duplicate-member-names.json``.

A reader of a Capsule's JSON text refuses an object that holds one member name
twice, at any depth: RFC 8785 defines no canonical form for it, so two readers
that kept different values would compute different Capsule IDs. Each case is
JSON text and whether a reader ``accept``s it. The Python, Go, TypeScript and
Rust tests read every case. ``accept`` is written here, not derived by running
a reader.
"""
from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "vectors" / "cross-language" / "duplicate-member-names.json"

CASES = [
    ("distinct-names", True, '{"operator":"A","developer":"B"}', "no name repeats"),
    ("same-name-in-sibling-objects", True, '{"effect":{"type":"a"},"chain":{"type":"a"}}',
     "a name may be used once in each of two objects"),
    ("same-name-in-nested-object", True, '{"a":{"a":{"a":1}}}', "an object and the one it encloses are two objects"),
    ("same-name-in-array-items", True, '{"references":[{"type":"a"},{"type":"a"}]}', "each array item is its own object"),
    ("names-differ-in-case", True, '{"Operator":"A","operator":"A"}', "names compare code point by code point"),
    ("names-differ-in-normal-form", True, '{"\\u00e9":1,"e\\u0301":2}', "no Unicode normalization is applied"),
    ("name-equal-to-a-value", True, '{"a":"b","b":"a","c":["a","a"]}', "only member names are compared"),
    ("empty-name-once", True, '{"":1,"a":2}', "the empty string is a member name"),
    ("top-level", False, '{"operator":"A","operator":"B"}', "the top-level object repeats a name"),
    ("equal-values", False, '{"operator":"A","operator":"A"}', "the values do not matter"),
    ("apart", False, '{"operator":"A","developer":"B","operator":"A"}', "the two members need not be adjacent"),
    ("nested-object", False, '{"effect":{"status":"planned","status":"confirmed"}}', "an enclosed object repeats a name"),
    ("object-in-array", False, '{"references":[{"type":"a"},{"type":"a","type":"b"}]}', "an object in an array repeats a name"),
    ("object-in-nested-array", False, '{"a":[[{"b":1,"b":1}]]}', "an object in an array in an array repeats a name"),
    ("escaped-spelling", False, '{"operator":"A","\\u006fperator":"B"}', "names are compared after escapes are read"),
    ("escaped-pair-spelling", False, '{"\U0001f600":1,"\\ud83d\\ude00":2}', "a surrogate pair escape spells the same name"),
    ("empty-name-twice", False, '{"":1,"":2}', "the empty name repeats"),
    ("after-nested-object", False, '{"a":{"b":1},"a":{"b":1}}', "the enclosed objects are closed between the two members"),
    ("null-first", False, '{"chain":null,"chain":null}', "a null member counts"),
]


def main() -> None:
    fixture = {
        "description": (
            "JSON text a reader of Capsules accepts or refuses by whether an object holds one member name twice."
        ),
        "cases": [
            {"id": name, "accept": accept, "description": description, "json": text}
            for name, accept, text, description in CASES
        ],
    }
    OUT.write_text(json.dumps(fixture, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
