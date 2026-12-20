#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Generate the JSON text encoding vectors in ../../vectors/json-encoding/.

Every reader of a Capsule, a record or a Bundle (and of a Bundle's base64url
fragment) reads a JSON text as UTF-8 with no byte order mark and refuses
anything else as malformed input (#1043): a leading EF BB BF, UTF-16, UTF-32
and invalid UTF-8. Before, Python and TypeScript read a mark and Python also
read UTF-16 and UTF-32, while Go and Rust refused them, so one file could be
read by one verifier and refused by another.

Each case is the exact bytes of a JSON text (``hex``), the same bytes as an
unpadded base64url Bundle fragment (``fragment``), whether a reader
``accept``s it and a ``class``. An accepted case holds the value it reads as
(``value``) and its RFC 8785 form's SHA-256 (``jcs_sha256``).

Output: ``cases.json``, ``manifest.json`` and ``SHA256SUMS`` in
``vectors/json-encoding/`` (or ``--out DIR``). ``README.md`` is hand-written;
when present it is included in ``SHA256SUMS`` but never rewritten.
Deterministic: no clock, randomness or keys.

Run: cd python && python scripts/generate_json_encoding_vectors.py
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from agent_action_capsule.canonical import jcs

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vector_layout import dumps  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "vectors" / "json-encoding"

TEXT = '{"a":"b"}'
BOM8 = b"\xef\xbb\xbf"


def _fragment(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def accepted(case_id: str, description: str, data: bytes) -> dict:
    value = json.loads(data.decode("utf-8"))
    return {
        "id": case_id,
        "description": description,
        "class": "utf8",
        "accept": True,
        "hex": data.hex(),
        "fragment": _fragment(data),
        "value": value,
        "jcs_sha256": hashlib.sha256(jcs(value)).hexdigest(),
    }


def refused(case_id: str, description: str, cls: str, data: bytes) -> dict:
    return {
        "id": case_id,
        "description": description,
        "class": cls,
        "accept": False,
        "hex": data.hex(),
        "fragment": _fragment(data),
    }


def cases() -> list[dict]:
    plain = TEXT.encode("utf-8")
    return [
        accepted("pos-utf8", "Plain UTF-8, no byte order mark: accepted.", plain),
        accepted("pos-utf8-non-ascii", 'Plain UTF-8 holding a two-byte character in a string: accepted.',
                 '{"a":"é"}'.encode()),
        accepted("pos-bom-escaped-in-string",
                 'An escaped U+FEFF (\\ufeff) inside a string: accepted, the text itself starts with "{".',
                 b'{"a":"\\ufeff"}'),
        accepted("pos-bom-literal-in-string",
                 "A literal U+FEFF (EF BB BF) inside a string, not at the start of the text: accepted.",
                 b'{"a":"' + BOM8 + b'"}'),
        refused("neg-utf8-bom", "UTF-8 with a leading byte order mark (EF BB BF): refused as malformed.",
                "bom", BOM8 + plain),
        refused("neg-utf16le-bom", "UTF-16 little endian with its byte order mark: refused.",
                "utf16", b"\xff\xfe" + TEXT.encode("utf-16-le")),
        refused("neg-utf16be-bom", "UTF-16 big endian with its byte order mark: refused.",
                "utf16", b"\xfe\xff" + TEXT.encode("utf-16-be")),
        refused("neg-utf16le", "UTF-16 little endian, no byte order mark: refused.",
                "utf16", TEXT.encode("utf-16-le")),
        refused("neg-utf16be", "UTF-16 big endian, no byte order mark: refused.",
                "utf16", TEXT.encode("utf-16-be")),
        refused("neg-utf32le-bom", "UTF-32 little endian with its byte order mark: refused.",
                "utf32", b"\xff\xfe\x00\x00" + TEXT.encode("utf-32-le")),
        refused("neg-utf32be-bom", "UTF-32 big endian with its byte order mark: refused.",
                "utf32", b"\x00\x00\xfe\xff" + TEXT.encode("utf-32-be")),
        refused("neg-utf32le", "UTF-32 little endian, no byte order mark: refused.",
                "utf32", TEXT.encode("utf-32-le")),
        refused("neg-utf32be", "UTF-32 big endian, no byte order mark: refused.",
                "utf32", TEXT.encode("utf-32-be")),
        refused("neg-invalid-utf8", "A string holding the byte FF, which is not UTF-8: refused.",
                "invalid_utf8", b'{"a":"\xff"}'),
        refused("neg-surrogate-utf8", "A string holding ED A0 80, the UTF-8 form of an unpaired surrogate: refused.",
                "invalid_utf8", b'{"a":"\xed\xa0\x80"}'),
    ]


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    doc = {
        "description": (
            "JSON text encoding shared by every implementation (#1043): a JSON text is UTF-8 with "
            "no byte order mark; a leading EF BB BF, UTF-16, UTF-32 and invalid UTF-8 are refused "
            "as malformed, for records, Bundles and Bundle fragments. Generated by "
            "python/scripts/generate_json_encoding_vectors.py."
        ),
        "cases": cases(),
    }
    text = dumps(doc)
    (out / "cases.json").write_text(text, encoding="utf-8")
    manifest = {
        "spec": "RFC 8259 section 8.1; spec/draft-mih-scitt-agent-action-capsule-08.md (#1043, #1044)",
        "provenance": "spec-derived",
        "generator": "python/scripts/generate_json_encoding_vectors.py",
        "files": [{
            "path": "cases.json",
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "count": len(doc["cases"]),
        }],
    }
    (out / "manifest.json").write_text(dumps(manifest), encoding="utf-8")
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}"
             for p in sorted(out.iterdir()) if p.is_file() and p.name != "SHA256SUMS"]
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=OUT)
    write(parser.parse_args().out)


if __name__ == "__main__":
    main()
