# SPDX-License-Identifier: BSD-3-Clause
"""Command-line front door for the Agent Action Capsule reference verifier.

Thin wrapper over the library: argument parsing -> ``verify`` / ``verify_store``
-> formatted output. It does **not** reimplement verification.

    agent-action-capsule verify <capsule.json>
        Class-1 payload verification (spec §6). Prints ok, each finding with its
        §6 check number / severity / detail, the derived modes, and the
        recomputed capsule_id, and states what was not checked: any signature.
        ``--json`` for the raw VerificationResult.

    agent-action-capsule verify --store <dir-or-file> [<capsule.json>]
        Store-level chain checks (supersedes / concurrent-supersedes /
        open-items) over a set of capsules: a directory of ``*.json`` files, a
        ledger store directory, a ``ledger.db`` directory (through an installed
        ledger loader), a JSONL ledger, or one JSON document. A
        ledger's bookkeeping lines are counted, not verified, and it is not
        compared with its checkpoints; see ``_load_store``.

    agent-action-capsule verify --transparent <signed-statement> --issuer-key <pem> \\
            [--log-key <pem>] [--capsule <capsule.json>] [--leaf-entry-hex <hex>]
        Two-layer verification: the SCITT/COSE *substrate* layer (signature +
        optional receipt) via the optional ``scitt-cose`` package, then the
        *payload* layer (Class-1) on the authenticated capsule. The substrate
        layer reports ``anchored`` ONLY when a receipt proves this statement's
        own log entry and ``--capsule`` is the Capsule whose ID it registers.

    agent-action-capsule anchor submit <capsule_id> [--ts-url URL] [--timeout SEC]
        Submit a capsule_id digest to a SCITT Transparency Service (digest-only
        POST; no business content crosses the wire). Returns a Transparent Statement
        with an embedded COSE Receipt. Requires the ``[anchor]`` extra.

Exit codes: 0 = ok; 1 = ran and NOT ok; 2 = could not run (bad input, missing
key, optional dependency not installed). Never a bare traceback.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import math
import os
import re
import sys
import unicodedata
from collections import Counter
from collections.abc import Mapping
from importlib.metadata import distributions
from pathlib import Path
from typing import Any, NoReturn, TextIO

from . import verify, verify_store
from .canonical import DuplicateNameError, json_digest, loads_bounded, loads_capsule
from .verify import _StoreIndex

EXIT_OK = 0
EXIT_NOT_OK = 1
EXIT_CANNOT_RUN = 2


# --------------------------------------------------------------------------- IO
def _load_json(path: str) -> Any:
    with open(path, encoding="utf-8") as fh:
        return loads_capsule(fh.read())


#: The lines a capsule ledger may hold that are not Capsules: the ledger's own
#: bookkeeping, as capsule-emit writes it. Values are the names the summary
#: prints.
LEDGER_BOOKKEEPING_KINDS = {
    "checkpoint_stamp": "checkpoint stamp",
    "disclosure_record": "disclosure record",
    "checkpoint_witness_backfill": "witness backfill",
}

#: The exact members each bookkeeping kind carries: (required, optional). A
#: line is bookkeeping only when its members fit one of these, so a Capsule or
#: a padding record cannot be relabelled with ``kind`` to skip its own checks.
_BOOKKEEPING_MEMBERS = {
    "checkpoint_stamp": ({"kind", "v", "capsule_id", "checkpoint"}, {"checkpoint_cose"}),
    "checkpoint_witness_backfill": ({"kind", "v", "capsule_id", "checkpoint_entry_digest", "witness"}, set()),
    "disclosure_record": (
        {
            "kind", "v", "capsule_id", "audience", "selector", "disclosed_capsule_ids",
            "disclosed_fields", "suppressed_fields", "completeness", "timestamp",
        },
        {"signature", "key_id"},
    ),
}

_HEX64 = re.compile(r"[0-9a-f]{64}")
_PADDING_MEMBERS = {"capsule_id", "record_type", "epistemic_type", "store_nonce"}
_SEGMENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


@dataclasses.dataclass
class _Store:
    """What ``_load_store`` read: the Capsules to verify in ledger order, the
    bookkeeping and padding lines it counted instead, notices (skipped lines),
    and problems that make the run not ok."""

    capsules: list[Any] = dataclasses.field(default_factory=list)
    bookkeeping: Counter = dataclasses.field(default_factory=Counter)
    padding: int = 0
    notices: list[str] = dataclasses.field(default_factory=list)
    problems: list[str] = dataclasses.field(default_factory=list)
    #: Index in ``capsules`` to record class, for what a ledger loader gave as
    #: other than a signed ``capsule``: checked, never counted as verified.
    apart: dict[int, str] = dataclasses.field(default_factory=dict)
    #: Every position a loader gave as other than ``capsule``, by class,
    #: whether its line was a Capsule, bookkeeping, padding or unreadable.
    classes: Counter = dataclasses.field(default_factory=Counter)
    #: Whether this is a ledger, whose checkpoints are not compared with it,
    #: and not a set of capsule files or one JSON document of capsules.
    ledger: bool = False


class _StoreUnreadable(ValueError):
    """The store's own structure (a ledger store's manifest) is not readable."""


def _padding_problem(record: dict) -> str | None:
    """The Evidence Layer padding rules (vectors/evidence-layer/padding/README.md),
    after removing the local-only ``signature``/``key_id``; None when valid."""
    body = {k: v for k, v in record.items() if k not in ("signature", "key_id")}
    nonce = body.get("store_nonce")
    if not isinstance(nonce, str) or not _HEX64.fullmatch(nonce):
        return "store_nonce is not 64 lowercase hex"
    extra = sorted(set(body) - _PADDING_MEMBERS)
    if extra:
        return f"extra member {extra[0]!r}"
    if body.get("epistemic_type") != "producer_claim":
        return "epistemic_type is not producer_claim"
    if body.get("capsule_id") != json_digest({k: v for k, v in body.items() if k != "capsule_id"}):
        return "capsule_id does not recompute"
    return None


def _bookkeeping_problem(item: dict) -> str | None:
    """Why ``item`` (which has ``kind``) is not one of the bookkeeping lines a
    capsule ledger holds; None when it is one. Checks shape only: the
    checkpoints themselves are ``verify --bundle``'s to verify."""
    kind = item["kind"]
    if not isinstance(kind, str) or kind not in _BOOKKEEPING_MEMBERS:
        return f"kind={kind!r} is not a recognized bookkeeping line"
    required, optional = _BOOKKEEPING_MEMBERS[kind]
    members = set(item)
    if not required <= members or not members <= required | optional:
        return f"kind={kind!r} line does not have that kind's members"
    if type(item["v"]) is not int or item["v"] != 1 or not isinstance(item["capsule_id"], str) or not _HEX64.fullmatch(item["capsule_id"]):
        return f"kind={kind!r} line has a bad v or capsule_id"
    if kind == "checkpoint_witness_backfill":
        body = {"checkpoint_entry_digest": item["checkpoint_entry_digest"], "witness": item["witness"]}
        expected = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if item["capsule_id"] != expected:
            return "witness backfill capsule_id does not recompute"
    return None


def _add(store: _Store, item: Any, where: str) -> None:
    """Sort one ledger item into a Capsule, a bookkeeping line or padding."""
    if isinstance(item, dict) and "kind" in item:
        problem = _bookkeeping_problem(item)
        if problem:
            store.problems.append(f"{where}: {problem}")
        else:
            store.bookkeeping[item["kind"]] += 1
            store.ledger = True  # only a ledger holds these, whatever its form
        return
    if isinstance(item, dict) and item.get("record_type") == "padding":
        problem = _padding_problem(item)
        if problem:
            store.problems.append(f"{where}: padding record: {problem}")
        else:
            store.padding += 1
        return
    store.capsules.append(item)


def _add_lines(store: _Store, data: bytes, name: str, *, segment: str | None = None, seen: dict | None = None) -> None:
    """Add a JSONL ledger's lines.

    A flat file (``segment`` None): an unparseable line is skipped with a
    notice, because a writer that crashed mid-line leaves such a fragment in
    place and it was never an entry; a parseable last line counts, newline or
    not, as capsule-emit's flat reader counts it.

    A ledger store segment (``segment`` is ``"active"`` or ``"closed"``): the
    store's index admits complete lines only, so the active segment's
    unterminated last line is skipped before parsing, and any other line that
    does not parse is a problem. ``seen`` maps each ``capsule_id`` to its first
    line's bytes: the index admits one, so a byte-identical later line is noted
    and not verified twice, and any other line under the same id is a problem
    (bytes, not parsed values, so ``true`` and ``1`` never compare equal)."""
    lines = data.split(b"\n")
    for number, raw in enumerate(lines, start=1):
        last = number == len(lines)
        if not raw.strip():
            continue
        where = f"{name} line {number}"
        if segment == "active" and last:
            store.notices.append(f"{where}: unterminated last line of the active segment, skipped")
            continue
        try:
            item = loads_capsule(raw)
        except DuplicateNameError as exc:
            store.problems.append(f"{where}: {exc}")
            continue
        except ValueError:
            if segment is None:
                store.notices.append(f"{where}: {'unterminated last line' if last else 'not JSON'}, skipped")
            else:
                store.problems.append(f"{where}: not JSON")
            continue
        if seen is not None and isinstance(item, dict) and isinstance(item.get("capsule_id"), str):
            first = seen.get(item["capsule_id"])
            if first is not None:
                if first == raw.strip():
                    store.notices.append(f"{where}: repeats capsule_id {item['capsule_id']}, skipped")
                else:
                    store.problems.append(f"{where}: a different line under capsule_id {item['capsule_id']}")
                continue
            seen[item["capsule_id"]] = raw.strip()
        _add(store, item, where)


def _load_ledger_store(root: Path) -> _Store:
    """A ledger store directory (checkpointed-local-log's ``LedgerStore``,
    managed): ``manifest.json`` lists the segments in order, and each mounted
    segment under ``segments/`` is JSONL. Read from the segments, the store's
    source of truth; its SQLite indexes are not opened. An unmounted (archived)
    segment is a problem: the ledger cannot be checked whole without it."""
    manifest_path = root / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        segments = manifest["segments"]
        active = manifest["active_segment"]
        if not isinstance(segments, list) or not all(isinstance(e, dict) for e in segments):
            raise TypeError("segments must be a list of objects")
        names = [entry["name"] for entry in segments]
        if not all(_SEGMENT_NAME.fullmatch(n) for n in names if isinstance(n, str)) or not all(
            isinstance(n, str) for n in names
        ):
            raise TypeError("a segment name is not a plain file name")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise _StoreUnreadable(f"{manifest_path} is not a ledger store manifest: {exc}") from exc
    if not names or len(set(names)) != len(names) or active != names[-1] or not segments[-1].get("mounted", True):
        raise _StoreUnreadable(f"{manifest_path}: segments must be unique, ending with the mounted active segment")
    store = _Store(ledger=True)
    seen: dict = {}
    for entry in segments:
        name = entry["name"]
        if not entry.get("mounted", True):
            store.problems.append(f"segment {name} is archived (unmounted); mount it to verify the ledger")
            continue
        path = root / "segments" / name
        if not path.is_file():
            raise _StoreUnreadable(f"{path}: segment listed in the manifest is missing")
        role = "active" if name == active else "closed"
        _add_lines(store, path.read_bytes(), f"segments/{name}", segment=role, seen=seen)
    return store


#: The entry point group a package registers to read a ledger this module does
#: not read itself (a directory holding ``ledger.db``). docs/ledger-grade.md
#: states the contract.
LEDGER_LOADER_GROUP = "agent_action_capsule.ledger_loaders"
_RECORD_CLASSES = ("capsule", "unsigned_capsule", "entry")


def _ledger_loaders() -> list:
    found: list = []
    seen: set = set()
    for dist in distributions():
        try:
            # The first copy of a distribution on sys.path is the one imported.
            name = re.sub(r"[-_.]+", "-", dist.metadata["Name"] or "").lower()
            if name in seen:
                continue
            seen.add(name)
            found.extend(ep for ep in dist.entry_points if ep.group == LEDGER_LOADER_GROUP)
        except Exception:  # broken metadata fails in several ways
            # A package that cannot be read registers nothing. If it was the
            # only loader, the run reports that none is installed.
            continue
    return found


def _reject_constant(token: str) -> None:
    raise ValueError(f"{token} is not JSON")


def _finite(token: str) -> float:
    number = float(token)
    if not math.isfinite(number):
        raise ValueError(f"{token} is out of range")
    return number


def _unique_members(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate member")
    return obj


def _add_position(store: _Store, record: Any, number: int) -> None:
    """Add what a ledger loader yielded for position ``number``. A shape outside
    the contract raises: the ledger was not read. A refused or unreadable record
    is a problem at its position."""
    if not isinstance(record, Mapping) or type(record.get("position")) is not int or record["position"] != number:
        raise ValueError(f"position {number}: not a mapping for that position")
    capsule_id = record.get("id")
    if not isinstance(capsule_id, str) or not _HEX64.fullmatch(capsule_id):
        raise ValueError(f"position {number}: id is not 64 lowercase hex")
    where = f"position {number}"
    if "refusal" in record:
        if "line" in record or "class" in record or not isinstance(record["refusal"], str):
            raise ValueError(f"{where}: a refusal is text and has no class or line")
        store.problems.append(f"{where}: {record['refusal']}")
        return
    line = record.get("line")
    if record.get("class") not in _RECORD_CLASSES or not isinstance(line, bytes):
        raise ValueError(f"{where}: needs a known class and the line as bytes")
    if record["class"] != "capsule":
        store.classes[record["class"]] += 1
    try:
        if b"\n" in line:
            raise ValueError("more than one line")
        item = loads_bounded(
            line.decode("utf-8"),
            object_pairs_hook=_unique_members,
            parse_constant=_reject_constant,
            parse_float=_finite,
        )
    except ValueError as exc:
        store.problems.append(f"{where}: the line cannot be read as a record: {exc}")
        return
    if not isinstance(item, dict) or item.get("capsule_id") != capsule_id:
        store.problems.append(f"{where}: the record's capsule_id is not the position's {capsule_id}")
        return
    held = len(store.capsules)
    _add(store, item, where)
    if record["class"] != "capsule" and len(store.capsules) > held:
        store.apart[held] = record["class"]


def _load_through_loader(root: Path) -> _Store:
    """A ledger read by the installed ledger loader. The whole ledger is read
    before anything is verified, so a read that fails verifies nothing."""
    loaders = _ledger_loaders()
    if len(loaders) != 1:
        names = ", ".join(sorted(ep.value for ep in loaders)) or "none"
        raise _StoreUnreadable(
            f"{root} holds a ledger.db, which needs exactly one installed ledger loader "
            f"(entry point group {LEDGER_LOADER_GROUP}); installed: {names}"
        )
    store = _Store(ledger=True)
    try:
        for number, record in enumerate(loaders[0].load()(str(root)), start=1):
            _add_position(store, record, number)
    except Exception as exc:  # a loader is third-party code: any failure is an unread ledger
        raise _StoreUnreadable(f"ledger loader {loaders[0].value}: {type(exc).__name__}: {exc}") from exc
    return store


def _is_one_document(data: bytes) -> bool:
    """Whether ``data`` is one JSON document, repeated member names or not,
    rather than one per line."""
    try:
        loads_bounded(data)
    except ValueError:
        return False
    return True


def _load_store(path: str) -> _Store:
    """A store is a directory of ``*.json`` capsules, a directory holding
    ``ledger.db`` (read by a ledger loader whatever else it holds), a ledger store directory
    (one holding ``manifest.json``), a single JSON document (a JSON array, a
    ``{"ledger": [...]}`` object or one capsule), or a JSONL ledger."""
    p = Path(path)
    if p.is_dir():
        # Any ledger.db entry, even a broken one: never fall back to old segments.
        if os.path.lexists(p / "ledger.db"):
            return _load_through_loader(p)
        if (p / "manifest.json").is_file():
            return _load_ledger_store(p)
        store = _Store()
        for f in sorted(p.glob("*.json")):
            _add(store, _load_json(str(f)), f.name)
        return store
    data = p.read_bytes()
    # A one-line ledger also parses as one JSON document, so its name decides.
    store = _Store(ledger=p.suffix == ".jsonl")
    if not data.strip():
        store.ledger = True
        return store
    try:
        doc = loads_capsule(data)
    except ValueError as exc:
        if isinstance(exc, DuplicateNameError) and _is_one_document(data):
            raise _StoreUnreadable(f"{path}: {exc}") from None
        store.ledger = True
        _add_lines(store, data, p.name)
        if not (store.capsules or store.bookkeeping or store.padding or store.problems):
            raise _StoreUnreadable(f"{path}: no JSON document and no JSONL line parses") from None
        return store
    if isinstance(doc, dict) and "ledger" in doc:
        if not isinstance(doc["ledger"], list):
            raise _StoreUnreadable(f"{path}: \"ledger\" is not a list")
        store.ledger = True
        items = doc["ledger"]
    elif isinstance(doc, list):
        items = doc
    else:
        items = [doc]
    for number, item in enumerate(items):
        _add(store, item, f"{p.name} item {number}")
    return store


def _store_summary(store: _Store) -> list[str]:
    lines: list[str] = []
    if store.bookkeeping:
        total = sum(store.bookkeeping.values())
        parts = ", ".join(
            f"{n} {LEDGER_BOOKKEEPING_KINDS[k]}{'s' if n != 1 else ''}" for k, n in sorted(store.bookkeeping.items())
        )
        lines.append(f"{total} bookkeeping entr{'ies' if total != 1 else 'y'} not checked ({parts}); only capsules are checked")
    if store.padding:
        lines.append(f"{store.padding} padding record{'s' if store.padding != 1 else ''} checked against the padding rules")
    if store.classes:
        parts = ", ".join(f"{n} {c}" for c, n in sorted(store.classes.items()))
        lines.append(f"{sum(store.classes.values())} record(s) not held as capsule, none verified evidence ({parts})")
    lines.extend(f"notice: {n}" for n in store.notices)
    lines.extend(f"problem: {n}" for n in store.problems)
    return lines


# ----------------------------------------------------------------- formatting
#: Controls, format characters such as the bidirectional ones, line and
#: paragraph separators, and lone surrogates.
_ESCAPED = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})


def printable(text: str) -> str:
    """``text`` as one line that a terminal shows as it is: a control or format
    character becomes its escape (``\\n``, ``\\x1b``, ``\\u202e``)."""
    return "".join(
        ch.encode("unicode_escape").decode("ascii") if unicodedata.category(ch) in _ESCAPED else ch for ch in text
    )


def _say(line: str, file: TextIO | None = None) -> None:
    """Print one line of the text report. It can hold text from a record or a
    file name, so every line but JSON goes through here."""
    print(printable(line), file=file)


#: What ``verify`` does not check without ``--transparent``: the ``not_checked``
#: member of a JSON result, and the words of the text one.
_NOT_CHECKED = ("signatures",)
_NOT_CHECKED_LEDGER = ("signatures", "ledger_checkpoints")
_NOT_CHECKED_TEXT = {
    _NOT_CHECKED: "any signature",
    _NOT_CHECKED_LEDGER: "any signature, or the ledger against its checkpoints",
}


def _result_to_dict(res, not_checked: tuple[str, ...] = ()) -> dict:
    out = {
        "ok": res.ok,
        "derived": res.assurance,
        "capsule_id_recomputed": res.capsule_id,
        "findings": [dataclasses.asdict(f) for f in res.findings],
    }
    if res.declared_retention:
        out["declared_retention"] = res.declared_retention
    if not_checked:
        out["not_checked"] = list(not_checked)
    return out


def _print_result(
    res, *, label: str | None = None, key: str = "ok", not_checked: tuple[str, ...] = ()
) -> None:
    head = f"  [{label}] " if label else "  "
    _say(f"{head}{key}: {res.ok}")
    if not_checked:
        _say(f"  not checked: {_NOT_CHECKED_TEXT[not_checked]}")
    if res.capsule_id:
        _say(f"  capsule_id (recomputed): {res.capsule_id}")
    d = res.assurance or {}
    if d:
        _say(
            f"  derived: effect_mode={d.get('effect_mode')} "
            f"attestation_mode={d.get('attestation_mode')} "
            f"ledger_mode={d.get('ledger_mode')}"
        )
    for entry in res.declared_retention:
        # Quoted, so that a value cannot pass for another member.
        said = " ".join(
            f"{name}={json.dumps(value, ensure_ascii=False)}" for name, value in entry.items() if name != "reference"
        )
        _say(f"  declared retention of references[{entry['reference']}], not verified: {said}")
    if not res.findings:
        _say("  findings: none")
    else:
        _say("  findings:")
        for f in res.findings:
            chk = f"check {f.check}" if f.check is not None else "check -"
            _say(f"    - [{f.severity}] ({chk}) {f.code}: {f.detail}")


# ------------------------------------------------------------------- handlers
def _cmd_payload(args) -> int:
    try:
        capsule = _load_json(args.capsule)
    except (OSError, ValueError) as exc:
        _say(f"error: cannot read capsule {args.capsule!r}: {exc}", file=sys.stderr)
        return EXIT_CANNOT_RUN
    res = verify(capsule)  # never raises
    if args.as_json:
        print(json.dumps(_result_to_dict(res, _NOT_CHECKED), indent=2, default=str))
    else:
        _say(f"Agent Action Capsule — Class-1 payload verification: {args.capsule}")
        _print_result(res, not_checked=_NOT_CHECKED)
    return EXIT_OK if res.ok else EXIT_NOT_OK


def _held_apart(loaded: _Store, capsule: Any) -> str | None:
    """The class of ``capsule`` when the ledger holds its id only apart from
    signed capsules."""
    capsule_id = capsule.get("capsule_id") if isinstance(capsule, dict) else None
    classes = [
        loaded.apart.get(i) for i, held in enumerate(loaded.capsules)
        if isinstance(held, dict) and held.get("capsule_id") == capsule_id
    ]
    return classes[0] if classes and all(classes) else None


def _not_evidence(loaded: _Store, capsule: Any, res: Any, record_class: str | None) -> dict:
    """What marks a result as not verified evidence, or ``{}``: the ledger holds
    the Capsule apart, or it duplicates one that is (a duplicates pair counts
    once, as its parent). In the second case the finding that says to count the
    pair is reworded, whatever the Capsule's own class."""
    mark = {"record_class": record_class, "not_verified_evidence": record_class} if record_class else {}
    # Decided from the Capsule's own chain, not from a finding: verifying one
    # Capsule against a store reports no duplicate_collapsed.
    chain = capsule.get("chain") if isinstance(capsule, dict) else None
    if not isinstance(chain, dict) or chain.get("relation") != "duplicates":
        return mark
    parent = _held_apart(loaded, {"capsule_id": chain.get("parent_capsule_id")})
    if not parent:
        return mark
    res.findings = [
        dataclasses.replace(
            f,
            detail=f"chain.relation='duplicates' over a parent held as {parent}; the pair counts once, "
            "as that parent, so it adds no verified evidence",
        )
        if f.code == "duplicate_collapsed"
        else f
        for f in res.findings
    ]
    return mark or {"not_verified_evidence": f"duplicate of an {parent}"}


def _marked_dict(res: Any, mark: dict, not_checked: tuple[str, ...]) -> dict:
    """The JSON result. A marked one reports ``checks_ok`` in place of ``ok``,
    so counting ``ok`` results never counts it."""
    out = _result_to_dict(res, not_checked)
    if mark:
        out["checks_ok"] = out.pop("ok")
        out.update(mark)
    return out


def _cmd_store(args) -> int:
    try:
        loaded = _load_store(args.store)
    except (OSError, ValueError) as exc:
        _say(f"error: cannot read store {args.store!r}: {exc}", file=sys.stderr)
        return EXIT_CANNOT_RUN
    store = loaded.capsules
    not_checked = _NOT_CHECKED_LEDGER if loaded.ledger else _NOT_CHECKED
    # The summary goes to stderr under --json, so stdout stays the result document.
    summary_out = sys.stderr if args.as_json else sys.stdout

    if args.capsule:
        # Verify one capsule in the context of the store (chain-aware, check 6).
        try:
            capsule = _load_json(args.capsule)
        except (OSError, ValueError) as exc:
            _say(f"error: cannot read capsule {args.capsule!r}: {exc}", file=sys.stderr)
            return EXIT_CANNOT_RUN
        res = verify(capsule, store=store)
        mark = _not_evidence(loaded, capsule, res, _held_apart(loaded, capsule))
        if args.as_json:
            print(json.dumps(_marked_dict(res, mark, not_checked), indent=2, default=str))
        else:
            _say(f"Class-1 verification of {args.capsule} against store {args.store}:")
            if mark:
                _say(f"  not verified evidence: {mark['not_verified_evidence']}")
            _print_result(res, key="checks_ok" if mark else "ok", not_checked=not_checked)
        for line in _store_summary(loaded):
            _say(line, file=summary_out)
        return EXIT_OK if res.ok and not loaded.problems else EXIT_NOT_OK

    # No focus capsule: verify the whole store (supersedes / concurrent-supersedes).
    results = verify_store(store)
    marks = [_not_evidence(loaded, c, r, loaded.apart.get(i)) for i, (c, r) in enumerate(zip(store, results))]
    if args.as_json:
        print(json.dumps([_marked_dict(r, m, not_checked) for r, m in zip(results, marks)], indent=2, default=str))
    else:
        _say(f"Store-level verification of {marks.count({})} capsule(s) in {args.store}:")
        for i, (r, m) in enumerate(zip(results, marks)):
            apart = f", {m['not_verified_evidence']}, not verified evidence" if m else ""
            _print_result(r, label=f"{i}{apart}", key="checks_ok" if m else "ok", not_checked=not_checked)
    # A Capsule marked above is outside the headline's number already, and one
    # whose parent is no Capsule in this store, as check 6 reads it, has no pair here.
    index = _StoreIndex(store)
    duplicates = sum(
        not m
        and any(f.code == "duplicate_collapsed" for f in r.findings)
        and index.capsule(c["chain"]["parent_capsule_id"]) is not None
        for c, r, m in zip(store, results, marks)
    )
    if duplicates:
        _say(
            f"{duplicates} of the {marks.count({})} capsules duplicate{'s' if duplicates == 1 else ''} "
            "another one in this store; such a pair counts once, as the capsule it duplicates",
            file=summary_out,
        )
    for line in _store_summary(loaded):
        _say(line, file=summary_out)
    return EXIT_OK if all(r.ok for r in results) and not loaded.problems else EXIT_NOT_OK


def _producer_key(path: str):  # noqa: ANN202 - a cosekey.Key, imported with the optional extra
    from . import cosekey
    from .transparent import SubstrateInputError

    try:
        return cosekey.parse(Path(path).read_bytes())
    except ValueError as exc:
        raise SubstrateInputError(f"{path} is not a public COSE_Key: {exc}") from exc


def _cmd_transparent(args) -> int:
    # Optional extra: the SCITT/COSE substrate verifier. Never a traceback when
    # absent — a clear, actionable message instead.
    try:
        from . import transparent as _t
    except ImportError as exc:  # pragma: no cover - exercised via subprocess test
        print(
            "error: --transparent needs the optional substrate verifier.\n"
            "       install it with:  pip install 'agent-action-capsule[transparent]'\n"
            f"       (import error: {printable(str(exc))})",
            file=sys.stderr,
        )
        return EXIT_CANNOT_RUN

    if not args.issuer_key:
        _say(
            "error: --transparent requires --issuer-key <pem> to verify the "
            "COSE_Sign1 signature and obtain the authenticated payload.",
            file=sys.stderr,
        )
        return EXIT_CANNOT_RUN

    try:
        report = _t.verify_transparent(
            statement_path=args.capsule,
            issuer_key_path=args.issuer_key,
            log_key_path=args.log_key,
            leaf_entry_hex=args.leaf_entry_hex,
            capsule_path=args.registered_capsule,
            producer_keys=[_producer_key(path) for path in args.producer_keys],
        )
    except (OSError, _t.SubstrateInputError) as exc:
        _say(f"error: {exc}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    if args.as_json:
        out = dict(report.__dict__)
        if report.payload is not None:
            out["payload"] = _result_to_dict(report.payload)
        print(json.dumps(out, indent=2, default=str))
    else:
        _say(f"Two-layer verification of Signed Statement: {args.capsule}")
        _say("  substrate (SCITT/COSE, via scitt-cose):")
        _say(f"    signature_verified : {report.signature_verified}")
        _say(f"    receipt_verified   : {report.receipt_verified}")
        _say(f"    attestation_tier   : {report.attestation_tier}")
        if report.authenticated_capsule_id is not None:
            _say(f"    capsule_id         : {report.authenticated_capsule_id}")
        if report.producer_signature is not None:
            _say(f"    producer_signature : {report.producer_signature}")
        for e in report.substrate_errors:
            _say(f"    [ERR] {e}")
        for r in report.tier_reasons:
            _say(f"    [NOT ANCHORED] {r}")
        for f in report.receipt_findings:
            _say(f"    [FINDING] {f}")
        _say("  payload (Agent Action Capsule, Class-1):")
        if report.payload is None:
            if report.authenticated_capsule_id is not None:
                _say("    skipped — registration authenticates Capsule ID, not Capsule JSON")
            else:
                _say("    skipped — substrate did not authenticate the payload")
        else:
            _print_result(report.payload)
    return EXIT_OK if report.ok else EXIT_NOT_OK


# ---------------------------------------------------------------- anchor handler
def _cmd_anchor_submit(args) -> int:
    try:
        from .anchor import AnchorError, AnchorResult, submit_anchor
    except ImportError as exc:  # pragma: no cover
        print(
            "error: anchor submit needs the optional anchor client.\n"
            "       install it with:  pip install 'agent-action-capsule[anchor]'\n"
            f"       (import error: {printable(str(exc))})",
            file=sys.stderr,
        )
        return EXIT_CANNOT_RUN

    capsule_id: str = args.capsule_id.strip()
    if len(capsule_id) != 64 or not all(c in "0123456789abcdef" for c in capsule_id):
        _say(
            f"error: capsule_id must be a 64-character lowercase hex string, got {capsule_id!r}",
            file=sys.stderr,
        )
        return EXIT_CANNOT_RUN

    try:
        result = submit_anchor(capsule_id, ts_url=args.ts_url, timeout=args.timeout)
    except Exception as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            _say(f"error: anchor submit failed: {exc}", file=sys.stderr)
        return EXIT_NOT_OK

    if isinstance(result, AnchorError):
        if args.as_json:
            print(json.dumps({"ok": False, "error": result.error, "ts_url": result.ts_url}, indent=2))
        else:
            _say(f"error: anchor submit failed: {result.error}", file=sys.stderr)
        return EXIT_NOT_OK

    assert isinstance(result, AnchorResult)
    if args.as_json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "capsule_id": result.capsule_id,
                    "ts_url": result.ts_url,
                    "entry_hash": result.entry_hash,
                    "receipt_size": len(result.receipt),
                    "transparent_size": len(result.transparent_statement),
                },
                indent=2,
            )
        )
    else:
        _say("Agent Action Capsule — anchor submit")
        _say(f"  capsule_id  : {result.capsule_id}")
        _say(f"  ts_url      : {result.ts_url}")
        _say(f"  entry_hash  : {result.entry_hash}")
        _say(f"  receipt     : {len(result.receipt)} bytes")
        _say(f"  transparent : {len(result.transparent_statement)} bytes")
    return EXIT_OK


# ---------------------------------------------------------------------- parser
class _Parser(argparse.ArgumentParser):
    """Its error message repeats arguments, so it is escaped like the report.
    Subcommands use this class too."""

    def error(self, message: str) -> NoReturn:
        super().error(printable(message))


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="agent-action-capsule",
        description="Reference verifier for the Agent Action Capsule SCITT profile.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="verify a capsule, a store, or a Signed Statement")
    v.add_argument("capsule", nargs="?", help="path to a capsule JSON (or a Signed Statement with --transparent)")
    v.add_argument("--store", help="verify store-level chain checks over a dir-of-capsules, a ledger store directory, a ledger.db directory or a ledger file")
    v.add_argument("--transparent", action="store_true", help="input is a SCITT Signed Statement; verify substrate + payload")
    v.add_argument("--issuer-key", dest="issuer_key", help="PEM public key of the statement issuer (required with --transparent)")
    v.add_argument("--log-key", dest="log_key", help="PEM public key of the transparency log (to verify a receipt)")
    v.add_argument("--leaf-entry-hex", dest="leaf_entry_hex", help="hex log entry expected for this statement (computed from it when absent)")
    v.add_argument("--capsule", dest="registered_capsule", metavar="FILE", help="with --transparent: the Capsule JSON whose Capsule ID the statement registers (needed for 'anchored')")
    v.add_argument("--producer-key", dest="producer_keys", metavar="FILE", action="append", default=[], help="with --capsule: a producer's public COSE_Key (CBOR), needed when the Capsule carries an ML-DSA signature; repeatable")
    v.add_argument("--json", dest="as_json", action="store_true", help="machine-readable JSON output")

    a = sub.add_parser("anchor", help="submit a capsule_id digest to a SCITT Transparency Service")
    a_sub = a.add_subparsers(dest="anchor_cmd", required=True)
    a_s = a_sub.add_parser("submit", help="post capsule_id to a TS; receive a COSE Receipt")
    a_s.add_argument("capsule_id", help="64-char lowercase-hex capsule_id to anchor")
    a_s.add_argument("--ts-url", dest="ts_url", default=None, help="TS base URL (default: AAC_ANCHOR_URL env var)")
    a_s.add_argument("--timeout", type=float, default=30.0, help="per-request HTTP timeout in seconds (default: 30)")
    a_s.add_argument("--json", dest="as_json", action="store_true", help="machine-readable JSON output")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "verify":
        if args.transparent:
            if not args.capsule:
                parser.error("verify --transparent requires a Signed Statement path")
            return _cmd_transparent(args)
        if args.store:
            return _cmd_store(args)
        if not args.capsule:
            parser.error("verify requires a capsule path (or --store, or --transparent)")
        return _cmd_payload(args)
    if args.command == "anchor":
        if args.anchor_cmd == "submit":
            return _cmd_anchor_submit(args)
    parser.error(f"unknown command {args.command!r}")
    return EXIT_CANNOT_RUN  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
