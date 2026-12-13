# SPDX-License-Identifier: BSD-3-Clause
"""``verify_settlements`` over ML-DSA legs: the cases every implementation runs.

``vectors/settlement/mldsa-cases.json`` is read by this file and by the Go,
TypeScript and Rust settlement tests. Each expected result is written by hand
below; nothing in the generator runs the verifier. Rewrite the file with::

    python tests/test_settlement_mldsa.py

(ML-DSA signatures are randomized, so a rewrite changes the signature bytes,
and in the cases that wrap an ML-DSA-signed object also that object's digest
and the Capsule IDs that commit to it.)

A case carries the leg records, the candidate COSE keys (hex), the key policy,
and ``expect``: ``conforming``, ``failures``, ``settlements`` and ``keys``
(``"<leg>:<key>"`` for each authenticated record), with Capsule IDs replaced
by the leg's label. ``expect_without_mldsa`` is the result on a runtime that
cannot check ML-DSA.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("scitt_cose")

from agent_action_capsule import cosekey  # noqa: E402
from agent_action_capsule.settlement import verify_settlements  # noqa: E402

HERE = Path(__file__).resolve().parent
CASES_FILE = HERE.parents[1] / "vectors" / "settlement" / "mldsa-cases.json"
CASES = {c["id"]: c for c in json.loads(CASES_FILE.read_text())["cases"]} if CASES_FILE.exists() else {}


def run(case: dict, keys: list | None = None) -> dict:
    labels = case["labels"]
    report = verify_settlements(
        case["capsules"],
        key_policy=case["key_policy"],
        keys=[cosekey.parse(bytes.fromhex(k)) for k in case["keys"]] if keys is None else keys,
    )
    # A record id is "<capsule_id>:<key>"; callers look it up whole.
    assert all(rid.split(":", 1)[1] == key for rid, key in report.keys.items())
    return {
        "conforming": report.conforming,
        "failures": [{"records": [labels[r] for r in f["records"]], "code": f["code"]} for f in report.failures],
        "settlements": [{**{k: v for k, v in s.items() if k != "iso20022"}, "terms": labels[s["terms"]]}
                        for s in report.settlements],
        "keys": sorted(f"{labels[cid]}:{key}" for cid, key in (rid.split(":", 1) for rid in report.keys)),
    }


@pytest.mark.parametrize("case_id", list(CASES))
def test_case(case_id):
    if not cosekey.mldsa_available():
        pytest.skip("this runtime cannot check ML-DSA")
    assert run(CASES[case_id]) == CASES[case_id]["expect"]


@pytest.mark.parametrize("case_id", [i for i, c in CASES.items() if "expect_without_mldsa" in c])
def test_case_on_a_runtime_without_mldsa(case_id, monkeypatch):
    def unavailable(*_):
        raise cosekey.BackendUnavailable("no ML-DSA backend")

    monkeypatch.setattr(cosekey, "_mldsa_public_key", unavailable)
    assert run(CASES[case_id]) == CASES[case_id]["expect_without_mldsa"]


def test_mldsa_legs_settle_as_ed25519_legs_do():
    ed, pq = CASES["ed25519-agreed"]["expect"], CASES["mldsa65-agreed"]["expect"]
    assert {k: v for k, v in ed.items() if k != "keys"} == {k: v for k, v in pq.items() if k != "keys"}


def test_each_keys_value_picks_its_own_signers_candidate():
    case = CASES["mldsa65-agreed"]
    candidates = [cosekey.parse(bytes.fromhex(k)) for k in case["keys"]]
    assert len(candidates) > 2
    report = verify_settlements(case["capsules"], keys=candidates)
    by_thumbprint = {cosekey.thumbprint(k, "sha256").hex(): k for k in candidates}
    for rid, value in report.keys.items():
        capsule = next(c for c in case["capsules"] if c["capsule_id"] == rid.split(":")[0])
        signed_with = verify_settlements([capsule], keys=[by_thumbprint[value]])
        assert list(signed_with.keys.values()) == [value]


def test_no_keys_argument_leaves_an_mldsa_leg_unresolved():
    case = CASES["mldsa65-agreed"]
    report = verify_settlements(case["capsules"])
    assert [f["code"] for f in report.failures] == ["envelope_key_unresolved"] * 3
    assert report.settlements == [] and report.keys == {}


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------


def _generate() -> dict:
    sys.path.insert(0, str(HERE.parent / "scripts"))
    import generate_settlement_vectors as gs
    from cryptography.hazmat.primitives.asymmetric import mldsa

    class MLDSA:
        def __init__(self, name: str, alg: int) -> None:
            cls = mldsa.MLDSA65PrivateKey if alg == -49 else mldsa.MLDSA87PrivateKey
            self.alg = alg
            self.private = cls.from_seed_bytes(hashlib.sha256(f"settlement ML-DSA cases: {name}".encode()).digest())
            self.public = self.private.public_key().public_bytes_raw()
            self.cose = gs.cbor({1: 7, 3: alg, -1: self.public}).hex()

        def thumb(self, algorithm: str = "sha256") -> bytes:
            return cosekey.thumbprint(cosekey.parse(bytes.fromhex(self.cose)), algorithm)

        @property
        def name_in_report(self) -> str:
            return self.thumb().hex()

    class Ed:
        def __init__(self, key) -> None:
            self.key = key
            self.name_in_report = key.public_hex

    payer, payee = MLDSA("payer", -49), MLDSA("payee", -49)
    payer87, payee87 = MLDSA("payer 87", -50), MLDSA("payee 87", -50)
    stranger, stranger87 = MLDSA("stranger", -49), MLDSA("stranger 87", -50)
    ed_payer, ed_payee = Ed(gs.PAYER), Ed(gs.PAYEE)

    def envelope(capsule_id: str, key, *, hash_name: str = "sha256", signer=None, kid_of=None) -> tuple[str, str]:
        """(signature, key_id). ``signer`` signs instead of ``key``; ``kid_of`` names the kid."""
        if isinstance(key, Ed):
            return gs.producer_envelope(capsule_id, key.key).hex(), key.key.public_hex
        kid = (kid_of or key).thumb(hash_name)
        protected = gs.cbor({1: key.alg, 3: gs.CAPSULE_ID_MEDIA_TYPE, 4: kid})
        payload = bytes.fromhex(capsule_id)
        signature = (signer or key).private.sign(gs.cbor(["Signature1", protected, b"", payload]))
        return (b"\xd2" + gs.cbor([protected, {}, payload, signature])).hex(), kid.hex()

    def signed(record: dict, key, **how) -> dict:
        capsule = dict(record["capsule"])
        capsule["signature"], capsule["key_id"] = envelope(capsule["capsule_id"], key, **how)
        return {"label": record["label"], "capsule": capsule}

    def deal(payer_key, payee_key, *, payer_how=None, payee_how=None, payer_wraps=()) -> list[dict]:
        """Terms and payee leg sealed by the payee, payer leg by the payer."""
        terms = gs.terms_leg("terms", "payee", None, gs.USDC_1_5, [])
        paid = gs.observed_leg("payer", "payer", None, terms, gs.x402_ref(), gs.USDC_1_5, list(payer_wraps))
        got = gs.observed_leg("payee", "payee", None, terms, gs.x402_ref(), gs.USDC_1_5, [])
        return [signed(terms, payee_key), signed(paid, payer_key, **(payer_how or {})),
                signed(got, payee_key, **(payee_how or {}))]

    def wrap_signed_by(key: MLDSA) -> list[dict]:
        """An x402 offer (the payee's object) as a compact JWS signed by ``key``."""
        signing_input = gs.b64u(gs.jcs({"alg": "ML-DSA-65"})) + "." + gs.b64u(gs.jcs({"scheme": "exact"}))
        octets = (signing_input + "." + gs.b64u(key.private.sign(signing_input.encode()))).encode()
        return [gs.wrapped("x402.offer", octets, include_content=True)]

    def superseding() -> list[dict]:
        terms = gs.terms_leg("terms", "payee", None, gs.USDC_1_5, [])
        first = gs.observed_leg("payer-pending", "payer", None, terms, gs.x402_ref(), gs.USDC_1_5, [],
                                status="pending")
        later = gs.observed_leg("payer", "payer", None, terms, gs.x402_ref(), gs.USDC_1_5, [], minute=2)
        body = {k: v for k, v in later["capsule"].items() if k != "capsule_id"}
        body["chain"] = {"parent_capsule_id": first["capsule"]["capsule_id"], "relation": "supersedes"}
        body["assurance"] = {**body["assurance"], "ledger_mode": "chained"}
        later = gs.seal("payer", body, None)
        got = gs.observed_leg("payee", "payee", None, terms, gs.x402_ref(), gs.USDC_1_5, [])
        return [signed(terms, payee), signed(first, payer), signed(later, payer), signed(got, payee)]

    def policy(payer_keys: list[str], payee_keys: list[str]) -> dict:
        return {"payer": payer_keys, "payee": payee_keys}

    def names(**legs) -> list[str]:
        return sorted(f"{label.replace('_', '-')}:{key.name_in_report}" for label, key in legs.items())

    def fail(code: str, *labels: str) -> dict:
        return {"records": list(labels), "code": code}

    def state(payment_state, **extra) -> list[dict]:
        return [{"terms": "terms", "payment_state": payment_state, **extra, "delivery_state": "none"}]

    agreed = state("agreed", agreed_status="settled", terms_amount="equal")

    def expect(settlements: list[dict], keys: list[str], *failures: dict) -> dict:
        return {"conforming": not failures, "failures": list(failures), "settlements": settlements, "keys": keys}

    cases = []

    def case(case_id, description, records, candidates, result, *, key_policy=None, without=None):
        out = {
            "id": case_id,
            "description": description,
            "capsules": [r["capsule"] for r in records],
            "labels": {r["capsule"]["capsule_id"]: r["label"] for r in records},
            "keys": [k.cose for k in candidates],
            "key_policy": key_policy,
            "expect": result,
        }
        if without is not None:
            out["expect_without_mldsa"] = without
        cases.append(out)

    all_unchecked = [fail("envelope_unchecked", label) for label in ("terms", "payer", "payee")]
    pq_policy = policy([payer.name_in_report], [payee.name_in_report])
    pq_names = names(terms=payee, payer=payer, payee=payee)
    payee_only = names(terms=payee, payee=payee)

    case("ed25519-agreed", "The Ed25519 twin of mldsa65-agreed.", deal(ed_payer, ed_payee), [],
         expect(agreed, names(terms=ed_payee, payer=ed_payer, payee=ed_payee)),
         key_policy=policy([ed_payer.name_in_report], [ed_payee.name_in_report]))
    case("mldsa65-agreed", "ML-DSA-65 legs, each key among several candidates.", deal(payer, payee),
         [stranger, payee, stranger87, payer], expect(agreed, pq_names), key_policy=pq_policy,
         without=expect([], [], *all_unchecked))
    case("mldsa87-agreed", "ML-DSA-87 legs.", deal(payer87, payee87), [payer87, payee87],
         expect(agreed, names(terms=payee87, payer=payer87, payee=payee87)),
         key_policy=policy([payer87.name_in_report], [payee87.name_in_report]))
    mixed_names = names(terms=ed_payee, payer=payer, payee=ed_payee)
    case("mixed-algorithms-agreed", "An ML-DSA-65 payer and an Ed25519 payee.", deal(payer, ed_payee), [payer],
         expect(agreed, mixed_names), key_policy=policy([payer.name_in_report], [ed_payee.name_in_report]),
         without=expect(state("payee_stated"), names(terms=ed_payee, payee=ed_payee),
                        fail("envelope_unchecked", "payer")))
    case("no-candidate-keys", "No candidate key at all: nothing is checked and nothing is paid.",
         deal(payer, payee), [],
         expect([], [], *[fail("envelope_key_unresolved", label) for label in ("terms", "payer", "payee")]),
         key_policy=pq_policy)
    case("wrong-key", "Only a stranger's key is supplied.", deal(payer, payee), [stranger],
         expect([], [], *[fail("envelope_key_unresolved", label) for label in ("terms", "payer", "payee")]),
         key_policy=pq_policy)
    case("payer-key-missing", "Only the other leg's key is supplied: the payer leg is not read.",
         deal(payer, payee), [payee],
         expect(state("payee_stated"), payee_only, fail("envelope_key_unresolved", "payer")), key_policy=pq_policy,
         without=expect([], [], fail("envelope_unchecked", "terms"), fail("envelope_key_unresolved", "payer"),
                        fail("envelope_unchecked", "payee")))
    case("terms-key-missing", "Without the terms leg's key the payer leg answers no terms.",
         deal(payer, payee), [payer],
         expect([], names(payer=payer), fail("envelope_key_unresolved", "terms"),
                fail("envelope_key_unresolved", "payee"), fail("terms_ref_unresolved", "payer")))

    bad = deal(payer, payee)
    envelope_hex = bad[1]["capsule"]["signature"]
    bad[1]["capsule"]["signature"] = envelope_hex[:-2] + f"{int(envelope_hex[-2:], 16) ^ 1:02x}"
    case("bad-signature", "One bit of the payer leg's signature is flipped.", bad, [payer, payee],
         expect(state("payee_stated"), payee_only, fail("envelope_invalid", "payer")), key_policy=pq_policy)
    case("signed-by-another-key", "The payer leg names the payer's key but a stranger signed it.",
         deal(payer, payee, payer_how={"signer": stranger}), [payer, payee, stranger],
         expect(state("payee_stated"), payee_only, fail("envelope_invalid", "payer")), key_policy=pq_policy)
    case("kid-names-key-of-another-alg", "An ML-DSA-87 envelope whose kid is an ML-DSA-65 key's thumbprint.",
         deal(payer87, payee, payer_how={"kid_of": payer}), [payer, payee, payer87],
         expect(state("payee_stated"), payee_only, fail("envelope_invalid", "payer")))
    case("policy-has-the-other-partys-key", "The payer leg's key is not the one the policy lists for the payer.",
         deal(payer, payee), [payer, payee],
         expect(state("payee_stated"), pq_names, fail("sealer_not_authorized_for_role", "payer")),
         key_policy=policy([payee.name_in_report], [payee.name_in_report]))
    names87 = names(terms=payee87, payer=payer87, payee=payee87)
    case("policy-sha384-thumbprint-mldsa87", "A policy may name an ML-DSA-87 key by its SHA-384 thumbprint.",
         deal(payer87, payee87, payer_how={"hash_name": "sha384"}), [payer87, payee87], expect(agreed, names87),
         key_policy=policy([payer87.thumb("sha384").hex()], [payee87.thumb("sha384").hex()]))
    case("policy-sha384-thumbprint-mldsa65", "A SHA-384 thumbprint does not name an ML-DSA-65 key.",
         deal(payer, payee), [payer, payee],
         expect(state("payee_stated"), pq_names, fail("sealer_not_authorized_for_role", "payer")),
         key_policy=policy([payer.thumb("sha384").hex()], [payee.name_in_report]))
    case("one-key-under-two-thumbprints",
         "One ML-DSA-87 key seals both sides, named by SHA-256 on one and SHA-384 on the other.",
         deal(payer87, payer87, payer_how={"hash_name": "sha384"}), [payer87],
         expect(state(None), names(terms=payer87, payer=payer87, payee=payer87),
                fail("sealer_conflation", "payer", "payee")))
    case("wrapped-resigned-mldsa", "The payer re-signed the payee's object with its own ML-DSA leg key.",
         deal(payer, payee, payer_wraps=wrap_signed_by(payer)), [payer, payee],
         expect(state("payee_stated"), pq_names, fail("wrapped_resigned", "payer")), key_policy=pq_policy)
    case("wrapped-signed-by-another-mldsa", "The same object signed by someone else is not re-signing.",
         deal(payer, payee, payer_wraps=wrap_signed_by(stranger)), [payer, payee],
         expect(agreed, pq_names), key_policy=pq_policy)
    case("supersedes-by-the-same-mldsa-key", "The payer's settled leg supersedes its pending one.",
         superseding(), [payer, payee],
         expect(agreed, names(terms=payee, payer_pending=payer, payer=payer, payee=payee)), key_policy=pq_policy)
    return {"cases": cases}


if __name__ == "__main__":
    CASES_FILE.parent.mkdir(exist_ok=True)
    CASES_FILE.write_text(json.dumps(_generate(), indent=1, sort_keys=True) + "\n")
    print(f"wrote {CASES_FILE}")
