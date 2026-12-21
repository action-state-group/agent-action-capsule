#!/usr/bin/env python3
"""Checks for the revoked-grant cases and the worked example. Exit 0 = all pass.

1. The files on disk equal what generate_revoked_grant.py builds.
2. Every case runs through verify_revoked_grant.py and matches expected.json.
3. The three decided answers differ, so an always-no or always-yes checker fails.
4. An equal time is undecided; a receipt that is dropped gives undecided, not no.
5. The two example answers verify as signed refusals, and the retention one is
   classed correct after the commitment lapses and a breach inside it.
6. Every value the worked example quotes equals the vector file bytes.
7. SHA256SUMS lists every file here and matches it.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import re
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import generate_revoked_grant as gen  # noqa: E402
import verify_revoked_grant as chk  # noqa: E402
from agent_action_capsule import verify  # noqa: E402
from agent_action_capsule.evidence_request import (  # noqa: E402
    Refusal, check_refusal, classify_refusal, parse_reply, parse_request, request_digest,
    verify_refusal_offline)

failures: list[str] = []


def ok(cond: bool, msg: str) -> None:
    if not cond:
        failures.append(msg)


built = gen.build()
for rel, text in built.items():
    p = HERE / rel
    ok(p.exists() and p.read_text(encoding="utf-8") == text, f"drift: {rel}")

decided = set()
for d in sorted(HERE.glob("pos-composition-grant-*")) + sorted(HERE.glob("neg-composition-*")):
    if not (d / "expected.json").exists() or not (d / "input.json").exists():
        continue
    exp = json.loads((d / "expected.json").read_text())
    if "permitted" not in exp:
        continue  # a case of the earlier pack
    failed, permitted, _ = chk.check(json.loads((d / "input.json").read_text()))
    ok(failed == exp["failed_stage"] and permitted == exp["permitted"],
       f"{d.name}: got {failed}/{permitted}, expected {exp['failed_stage']}/{exp['permitted']}")
    if exp["permitted"] is not None:
        decided.add(exp["permitted"])
ok(decided == {"yes", "no", "undecided"}, f"decided answers are {sorted(decided)}")

base = json.loads((HERE / "pos-composition-grant-revoked-after-action/input.json").read_text())
eq = copy.deepcopy(base)
eq["revocation"] = gen.make_revocation(eq["grant"], eq["time_receipt"]["issued_at"])
ok(chk.check(eq)[1] == "undecided", "equal time must be undecided")
nr = copy.deepcopy(base)
nr["time_receipt"] = None
ok(chk.check(nr)[1] == "undecided", "dropping the receipt must give undecided, not no")
for name in ("after-action", "before-action"):
    c = json.loads((HERE / f"pos-composition-grant-revoked-{name}/input.json").read_text())
    ok(verify(c["what"]).ok, f"{name}: capsule must verify")

call = json.loads(built["mcp-example/tools-call-evidence-request.json"])
args = call["params"]["arguments"]
ok(sorted(args) == ["media_type", "request"] and args["media_type"] == "application/json",
   "evidence_request arguments must be exactly request and media_type")
ok(bool(re.fullmatch(r"[A-Za-z0-9_-]*", args["request"])), "request is not base64url without padding")
octets = base64.urlsafe_b64decode(args["request"] + "=" * (-len(args["request"]) % 4))
rd = request_digest(octets)
parsed = parse_request(octets, binding="json")
host = json.loads(built["mcp-example/capsule-tool-host.json"])
ok(parsed.subject.form == "record" and parsed.subject.content == host["capsule_id"],
   "the request must ask for the tool host's capsule")
ok(octets == (HERE / "mcp-example" / "evidence-request.json").read_bytes(), "evidence-request.json differs from the carried octets")
for n, reason in (("refusal-policy-declined", "policy_declined"), ("answer-retention-expired", "retention_expired")):
    msg = json.loads(built[f"mcp-example/{n}.json"])
    res = msg["result"]
    ok(msg["id"] == call["id"] and res["resultType"] == "complete" and res["isError"] is False
       and res["content"] == [] and res["structuredContent"]["media_type"] == args["media_type"],
       f"{n}: not a complete MCP result for the call")
    reply = base64.urlsafe_b64decode(res["structuredContent"]["reply"] + "=" * (-len(res["structuredContent"]["reply"]) % 4))
    r = parse_reply(reply, "json")
    ok(isinstance(r, Refusal) and r.request_digest == rd and r.reason == reason, f"{n}: wrong digest or reason")
    ok(check_refusal(json.loads(reply)).conformant, f"{n}: not conformant")
    ok(verify_refusal_offline(r), f"{n}: signature does not verify")
ok(classify_refusal("lapsed", "retention_expired") == "correct", "retention_expired after until")
ok(classify_refusal("in_force", "retention_expired") == "breach", "retention_expired inside until")
for n in ("caller", "tool-host"):
    c = json.loads(built[f"mcp-example/capsule-{n}.json"])
    ok(verify(c).ok, f"capsule-{n} must verify")

doc = (HERE.parent.parent.parent / "docs/examples/mcp-tool-call-worked-example.md").read_text()
b = json.loads((HERE / "pos-composition-grant-revoked-before-action/input.json").read_text())
quoted = [b["subject_digest"], b["what"]["capsule_id"], b["revocation"]["grant"], rd,
          host["capsule_id"], args["request"],
          b["grant"]["not_after"], b["grant"]["not_before"], b["revocation"]["revoked_at"],
          b["time_receipt"]["issued_at"], b["what"]["timestamp"]]
for n in ("refusal-policy-declined", "answer-retention-expired"):
    d = json.loads(built[f"mcp-example/{n}.json"])
    quoted += [d["decoded_reply"]["sig"], d["decoded_reply"]["key_id"], d["signing_body"],
               d["result"]["structuredContent"]["reply"]]
for rel, mid in (("tools-call-application.json", 7), ("tools-call-evidence-request.json", 8),
                 ("refusal-policy-declined.json", 8), ("answer-retention-expired.json", 8)):
    want = json.loads(built["mcp-example/" + rel])
    want.pop("decoded_reply", None)
    want.pop("signing_body", None)
    found = []
    for ln in doc.splitlines():
        if ln.startswith("{"):
            try:
                found.append(json.loads(ln))
            except ValueError:
                pass
    ok(want in found, f"example does not quote message {rel} byte for byte as JSON")
negs = sorted(p.name for p in HERE.glob("neg-composition-*") if (p / "expected.json").exists() and
              "permitted" in json.loads((p / "expected.json").read_text()))
ok(len(negs) == 15, f"expected 15 negatives, found {len(negs)}")
ok("fifteen" in doc.lower() and "thirteen are validly signed" in doc.lower(), "example must state 15 negatives, 13 validly signed")
for v in quoted:
    ok(v in doc, f"example does not quote: {v[:60]}")
for name, n in (("after", "11:00:00"), ("undecided", "10:30:00")):
    ok(n in doc, f"example lacks the {name} twin time {n}")

sums = {}
for line in (HERE / "SHA256SUMS").read_text().splitlines():
    h, _, f = line.partition("  ")
    sums[f] = h
for p in sorted(HERE.rglob("*")):
    if p.is_file() and p.name != "SHA256SUMS" and "__pycache__" not in p.parts:
        rel = p.relative_to(HERE).as_posix()
        ok(sums.get(rel) == hashlib.sha256(p.read_bytes()).hexdigest(), f"SHA256SUMS: {rel}")

print(json.dumps({"ok": not failures, "failures": failures}, indent=2))
sys.exit(1 if failures else 0)
