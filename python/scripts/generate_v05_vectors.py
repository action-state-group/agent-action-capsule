# SPDX-License-Identifier: BSD-3-Clause
"""Generate the spec_version -05 cases of the cross-language capsule corpus.

The -05 wire bump ("Identity and parties": a producer conforming to -05
emits -05; a verifier accepts -04 and -05) leaves the existing -04 cases in
../../vectors/capsule/ frozen: they are the evidence that format-4 Capsules
carrying -04 still verify. This script adds the -05 cases next to them.
Each is sealed with the reference compute_capsule_id and its expected.json is
derived from the reference verify(), then frozen ("reference-derived").

The first case is the -04 case pos-v4-jcs-chain-committed with only
spec_version changed, so the pair shows spec_version participates in
capsule_id while selecting no verification algorithm. The rest exercise the
registrations -05 adds (chain.relation follows; citation_purpose
ran_under and counterparty_half; effect.type inference_completion;
effect_attestation host_served_observed), so every
implementation that reads this corpus must carry the -05 registry values to
match the expected findings. citation_purpose counterparty_inclusion has no
vector: it cites an inclusion proof and checkpoint, for which no reference
`type` is defined yet, so any vector would have to mis-type the target.

Three cases cover the optional top-level decision_id that draft -07 defines
(issue #1021): a no-effect Capsule carrying it, the same Capsule with
decision_id changed under the original capsule_id (check 2 fails), and a
non-string decision_id (check 1, field_not_string). A case's "kind" names
the result the reference verify() must give; it defaults to positive.

Checks 1 and 2: a capsule_id in upper-case hex is malformed and is still
recomputed, so both checks fail; a chain with a malformed parent_capsule_id or
no relation fails check 1, with no store given; a digest_alg no verifier
implements fails check 1 and stops the computation. Six more reach rules of
check 1 no other case does: a missing REQUIRED member, an action_type outside
the closed set, constraints that is not an array, and a disposition without
approver or decision or with a human_disposed that is not a boolean. An
unregistered domain or provenance value is informational.

Check 4: verdict_class errored goes with the derived effect_mode
dispatched_unconfirmed only, so a dispatched and a failed effect pass and a
planned, a confirmed and a null one fail. With no effect member at all the
Capsule passes with an informational finding; a claimed "confirmed" in it is
still an overclaim (check 7).

The manifest (vectors.json; "spec" is the newest revision every case verifies
under, "spec_versions" lists every spec_version the corpus carries) and the SHA256SUMS in vectors/capsule/ and vectors/ are
updated in place; existing entries are kept.

Run:  cd python && PYTHONPATH=. python3 scripts/generate_v05_vectors.py
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from agent_action_capsule import DEFAULT_SPEC_VERSION, compute_capsule_id, json_digest, verify

VECTORS = Path(__file__).resolve().parents[2] / "vectors"
OUT = VECTORS / "capsule"
SPEC_V05 = "draft-mih-scitt-agent-action-capsule-05"
# The decision_id cases need -07, which defines the field, and
# neg-chain-parent-digest-alg-unsupported needs -08 (check 6), so -08 is the
# revision every case holds under. Their spec_version is still -05: both keep
# the value a producer emits.
SPEC_DOC = "draft-mih-scitt-agent-action-capsule-08"
PROVENANCE = "reference-derived"
HEX_1 = "1" * 64
HEX_2 = "2" * 64
HEX_3 = "3" * 64
HEX_5 = "5" * 64
PARENT = "a" * 64

assert DEFAULT_SPEC_VERSION == SPEC_V05, "the reference producer must emit -05"


def seal(capsule: dict) -> dict:
    body = {k: v for k, v in capsule.items() if k != "capsule_id"}
    body["capsule_id"] = compute_capsule_id(body)
    return body


def ident(action_id: str) -> dict:
    return {
        "spec_version": SPEC_V05,
        "format_version": "4",
        "canonicalization_id": "jcs",
        "action_id": action_id,
        "action_type": "decide",
        "operator": "ACME-CO",
        "developer": "agent@v1",
        "timestamp": "2026-09-26T00:00:00Z",
    }


def policy_executed() -> dict:
    return {"decision": "accept", "approver": "policy", "human_disposed": False, "verdict_class": "executed"}


def assurance(effect_mode: str, ledger_mode: str) -> dict:
    return {"attestation_mode": "self_attested", "effect_mode": effect_mode, "ledger_mode": ledger_mode}


def reference(purpose: str, digest: str) -> dict:
    return {"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": digest, "citation_purpose": purpose}


def structural_and_open_value_cases() -> list[dict]:
    """Each negative breaks one rule and is sealed after the change, so the
    capsule_id recomputes; neg-capsule-id-malformed carries the defect in the id."""
    def base(action_id: str, **members) -> dict:
        return {**ident(action_id), "assurance": assurance("not_applicable", "standalone"),
                "disposition": policy_executed(), **members}

    def without(block: dict, member: str) -> dict:
        return {k: v for k, v in block.items() if k != member}

    chained = {"assurance": assurance("not_applicable", "chained")}
    upper = seal(base("v05-capsule-id-malformed"))
    upper["capsule_id"] = upper["capsule_id"].upper()
    unsupported = base("v05-digest-alg-unsupported", digest_alg="SHA-512")
    without_id = base("v05-capsule-id-missing")
    cases = [
        ("neg-capsule-id-malformed", "negative",
         "capsule_id written in upper-case hex: it MUST be 64 lower-case hex digits (check 1), and the "
         "recomputed capsule_id is not equal to it (check 2).", upper),
        ("neg-chain-parent-malformed", "negative",
         "chain.parent_capsule_id is not a 64-hex capsule_id (check 1).",
         seal(base("v05-chain-parent-malformed", chain={"parent_capsule_id": "abc", "relation": "confirms"}, **chained))),
        ("neg-chain-relation-missing", "negative", "a chain block without its REQUIRED relation (check 1).",
         seal(base("v05-chain-relation-missing", chain={"parent_capsule_id": PARENT}, **chained))),
        ("neg-digest-alg-unsupported", "negative",
         "digest_alg names an algorithm the profile does not define: check 1 fails and no capsule_id is recomputed.",
         {**unsupported, "capsule_id": json_digest(unsupported)}),
        ("neg-capsule-id-missing", "negative",
         "no capsule_id: check 1 fails; the capsule_id is recomputed and there is none to compare it with.",
         without_id),
        ("neg-capsule-id-not-string", "negative",
         "capsule_id is a number: check 1 fails, and the recomputed capsule_id is not equal to it (check 2).",
         {**without_id, "capsule_id": 7}),
        ("neg-required-field-missing", "negative", "a Capsule without operator, a REQUIRED member (check 1).",
         seal(without(base("v05-required-field-missing"), "operator"))),
        ("neg-action-type-invalid", "negative", "action_type outside the closed {fyi, decide} set (check 1).",
         seal(base("v05-action-type-invalid", action_type="execute"))),
        ("neg-constraints-not-array", "negative", "constraints is an object, not an array (check 1).",
         seal(base("v05-constraints-not-array", constraints={"max_amount": "100"}))),
        ("neg-disposition-approver-missing", "negative", "a disposition without its REQUIRED approver (check 1).",
         seal(base("v05-approver-missing", disposition=without(policy_executed(), "approver")))),
        ("neg-disposition-decision-missing", "negative", "a disposition without its REQUIRED decision (check 1).",
         seal(base("v05-decision-missing", disposition=without(policy_executed(), "decision")))),
        ("neg-disposition-human-disposed-not-bool", "negative",
         "human_disposed is the string 'false', not a boolean (check 1).",
         seal(base("v05-human-disposed-not-bool", disposition={**policy_executed(), "human_disposed": "false"}))),
        ("pos-unknown-domain", "positive",
         "unregistered domain value: informational finding, ok stays true.",
         seal(base("v05-unknown-domain", domain="workflow"))),
        ("pos-unknown-provenance", "positive",
         "unregistered provenance value: informational finding, ok stays true.",
         seal(base("v05-unknown-provenance", provenance="hardware_tee"))),
    ]
    errored = {**policy_executed(), "verdict_class": "errored"}
    effect = {"type": "write_order", "irreversibility_class": "two_way", "request_digest": HEX_1}
    for name, kind, mode, record, what in (
        ("pos-errored-dispatched", "positive", "dispatched_unconfirmed",
         {**effect, "status": "dispatched", "effect_attestation": "runtime_claimed"}, "a dispatched effect, result unknown"),
        ("pos-errored-failed-effect", "positive", "dispatched_unconfirmed",
         {**effect, "status": "failed", "effect_attestation": "runtime_claimed"}, "a failed effect"),
        ("neg-errored-planned-effect", "negative", "not_applicable", {**effect, "status": "planned"}, "an effect only planned"),
        ("neg-errored-confirmed-effect", "negative", "confirmed",
         {**effect, "status": "confirmed", "response_digest": HEX_2, "effect_attestation": "gate_executed"}, "a confirmed effect"),
    ):
        result = "verifies" if kind == "positive" else "check 4 fails"
        cases.append((name, kind, f"verdict_class errored with {what}: derived effect_mode is {mode}; {result} (§5.4.2).",
                      seal(base(f"v05-{name[4:]}", disposition=errored, assurance=assurance(mode, "standalone"),
                                **({"effect": record} if record else {})))))
    # An errored Capsule without an `effect` member is reported, not refused; a null one is refused.
    cases.append(("pos-errored-without-effect", "positive",
                  "verdict_class errored with no effect member, carrying effect_mode not_applicable: an informational finding "
                  "says whether the effect happened is not known, the derived effect_mode is dispatched_unconfirmed, and "
                  "the carried one is no overclaim (§5.4.2, check 7).",
                  seal(base("v05-errored-without-effect", disposition=errored,
                            assurance=assurance("not_applicable", "standalone")))))
    cases.append(("neg-errored-without-effect-overclaim", "negative",
                  "verdict_class errored with no effect member, claiming effect_mode confirmed: the derived mode is "
                  "dispatched_unconfirmed, so the claim is an overclaim (check 7).",
                  seal(base("v05-errored-without-effect-overclaim", disposition=errored,
                            assurance=assurance("confirmed", "standalone")))))
    cases.append(("neg-errored-null-effect", "negative",
                  "verdict_class errored with effect null: only an absent effect member is reported; check 4 fails (§5.4.2).",
                  seal(base("v05-errored-null-effect", disposition=errored,
                            assurance=assurance("not_applicable", "standalone"), effect=None))))
    return [{"name": name, "kind": kind, "description": description, "input": capsule}
            for name, kind, description, capsule in cases]


def build_cases() -> list[dict]:
    frozen_v4 = json.loads((OUT / "pos-v4-jcs-chain-committed" / "input.json").read_text(encoding="utf-8"))
    decision_id_no_effect = seal({
        **ident("v05-decision-id-no-effect"),
        "action_type": "fyi",
        "decision_id": "dcn-01JX9Q4T7A",
        "assurance": assurance("not_applicable", "standalone"),
    })
    return [
        {
            "name": "pos-v05-spec-version-chain-committed",
            "description": (
                "pos-v4-jcs-chain-committed with only spec_version changed to -05: spec_version "
                "participates in capsule_id but selects no verification algorithm, so both verify."
            ),
            "input": seal({**frozen_v4, "spec_version": SPEC_V05}),
        },
        {
            "name": "pos-v05-chain-follows",
            "description": "-05 chain.relation 'follows' (the bare next-link) is a registered value.",
            "input": seal({
                **ident("v05-follows"),
                "assurance": assurance("not_applicable", "chained"),
                "disposition": policy_executed(),
                "chain": {"parent_capsule_id": PARENT, "relation": "follows"},
            }),
        },
        {
            "name": "pos-v05-effect-inference-completion-host-served",
            "description": (
                "-05 effect.type 'inference_completion' with effect_attestation "
                "'host_served_observed' (registered, runtime_claimed grade) and a response_digest."
            ),
            "input": seal({
                **ident("v05-inference"),
                "effect": {
                    "status": "confirmed",
                    "type": "inference_completion",
                    "request_digest": HEX_1,
                    "response_digest": HEX_2,
                    "effect_attestation": "host_served_observed",
                    "irreversibility_class": "two_way",
                },
                "assurance": assurance("confirmed", "standalone"),
                "disposition": policy_executed(),
            }),
        },
        {
            "name": "pos-v05-reference-counterparty-half",
            "description": (
                "-05 citation_purpose 'counterparty_half': a record holding a counterparty's half "
                "chains to its own head with 'follows' and cites the half by digest."
            ),
            "input": seal({
                **ident("v05-counterparty-half"),
                "action_type": "fyi",
                "assurance": assurance("not_applicable", "chained"),
                "chain": {"parent_capsule_id": PARENT, "relation": "follows"},
                "references": [reference("counterparty_half", HEX_3)],
            }),
        },
        {
            "name": "pos-v05-decision-id-no-effect",
            "kind": "positive",
            "description": (
                "-07 decision_id: a no-effect Capsule (no Effect Record) carries the optional "
                "top-level decision_id; any string verifies and its value is never interpreted."
            ),
            "input": decision_id_no_effect,
        },
        {
            "name": "neg-decision-id-tampered",
            "kind": "negative",
            "description": (
                "pos-v05-decision-id-no-effect with decision_id changed and the original capsule_id "
                "kept: decision_id participates in capsule_id, so check 2 fails."
            ),
            "input": {**decision_id_no_effect, "decision_id": "dcn-01JX9Q4T7B"},
        },
        {
            "name": "neg-decision-id-not-string",
            "kind": "negative",
            "description": (
                "-07 decision_id is a string: a number in its place fails check 1 "
                "(field_not_string), as for epoch_id; capsule_id is recomputed so only check 1 fails."
            ),
            "input": seal({**decision_id_no_effect, "decision_id": 7}),
        },
        {
            "name": "pos-v05-reference-ran-under",
            "description": (
                "-05 citation_purpose 'ran_under': the Capsule cites, by digest, a record stating "
                "the runtime environment and authority its action executed under."
            ),
            "input": seal({
                **ident("v05-ran-under"),
                "assurance": assurance("not_applicable", "standalone"),
                "disposition": policy_executed(),
                "references": [reference("ran_under", HEX_5)],
            }),
        },
        *structural_and_open_value_cases(),
    ]


def expected_for(description: str, capsule: dict) -> dict:
    res = verify(capsule)
    return {
        "description": description,
        "kind": "positive" if res.ok else "negative",
        "provenance": PROVENANCE,
        "ok": res.ok,
        "derived": res.assurance,
        **({"declared_retention": res.declared_retention} if res.declared_retention else {}),
        "capsule_id_recomputed": res.capsule_id,
        "findings": [
            {"check": f.check, "severity": f.severity, "code": f.code, "detail": f.detail} for f in res.findings
        ],
    }


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sha256_lines(root: Path, files: list[Path]) -> list[str]:
    rel = sorted((p.relative_to(root).as_posix() for p in files), key=lambda s: s.encode("utf-8"))
    return [f"{hashlib.sha256((root / r).read_bytes()).hexdigest()}  {r}" for r in rel]


def update_sums(sums: Path, root: Path, paths: list[Path]) -> None:
    """Rewrite entries for ``paths`` (relative to ``root``), keeping all others."""
    entries = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        entries[name] = digest
    for line in sha256_lines(root, paths):
        digest, name = line.split("  ", 1)
        entries[name] = digest
    ordered = sorted(entries, key=lambda s: s.encode("utf-8"))
    sums.write_text("".join(f"{entries[n]}  {n}\n" for n in ordered), encoding="utf-8")


def main() -> None:
    manifest_path = OUT / "vectors.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_name = {case["name"]: i for i, case in enumerate(manifest["cases"])}
    touched: list[Path] = []
    for case in build_cases():
        expected = expected_for(case["description"], case["input"])
        want = case.get("kind", "positive")
        if expected["kind"] != want:
            raise SystemExit(f"{case['name']}: reference verify() gave a {expected['kind']} result for a "
                             f"{want} case: {expected['findings']}")
        case_dir = OUT / case["name"]
        case_dir.mkdir(exist_ok=True)
        write_json(case_dir / "input.json", case["input"])
        write_json(case_dir / "expected.json", expected)
        touched += [case_dir / "input.json", case_dir / "expected.json"]
        entry = {"name": case["name"], "kind": expected["kind"], "description": case["description"],
                 "provenance": PROVENANCE}
        if case["name"] in by_name:
            manifest["cases"][by_name[case["name"]]] = entry
        else:
            manifest["cases"].append(entry)
    manifest["count"] = len(manifest["cases"])
    spec_versions = manifest.get("spec_versions", [manifest.get("spec")])
    manifest["spec_versions"] = sorted({*filter(None, spec_versions), SPEC_V05})
    # "spec" names the newest revision every case in the corpus verifies under.
    manifest["spec"] = SPEC_DOC
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    touched.append(manifest_path)

    update_sums(OUT / "SHA256SUMS", OUT, touched)
    update_sums(VECTORS / "SHA256SUMS", VECTORS, touched)
    print(f"wrote {len(build_cases())} -05 vectors to {OUT}")


if __name__ == "__main__":
    main()
