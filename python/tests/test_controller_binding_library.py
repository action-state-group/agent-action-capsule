# SPDX-License-Identifier: BSD-3-Clause
"""``agent_action_capsule.controller_binding`` over vectors/controller-binding-v0.

Every case runs from its inputs alone, and the library's report is compared
with the case's whole expected binding block and its issuer_independence, as
``go/controllerbinding/vectors_test.go`` does. The BIP-340 check is run on the
BIP's own rows. ``test_controller_binding_v0_vectors.py`` is the independent
reading of the same vectors.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from agent_action_capsule import controller_binding as cb
from agent_action_capsule.canonical import jcs

ROOT = Path(__file__).resolve().parents[2]
CORPUS = json.loads((ROOT / "vectors" / "controller-binding-v0" / "vectors.json").read_text(encoding="utf-8"))
CASES = CORPUS["cases"]


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _vector_credential(issuers):
    """The credential format the vectors fix for themselves (CB §10)."""

    def verify(octets, credential, keys):
        try:
            o = json.loads(octets)
        except ValueError:
            return cb.STATUS_FAIL
        if (not isinstance(o, dict) or len(o) != 5 or o.get("issuer") != credential.issuer
                or credential.issuer not in issuers):
            return cb.STATUS_FAIL
        if not all(isinstance(o.get(n), str) for n in ("issued_at", "organization", "sig")):
            return cb.STATUS_FAIL
        if o.get("keys") != list(keys):
            return cb.STATUS_FAIL
        signed = jcs({k: v for k, v in o.items() if k != "sig"})
        if not cb._verify_hex(credential.issuer, o["sig"], signed):
            return cb.STATUS_FAIL
        return cb.STATUS_PASS

    return verify


def _run(case):
    keys, times = [], []
    for half in case["inputs"]["halves"]:
        parsed = json.loads(half["octets_text"])
        keys.append(parsed["producer"])
        times.append(_time(parsed["issued_at"]))
    inputs = case["inputs"]
    opts = cb.Options(revocations=[r["octets_text"].encode() for r in inputs.get("revocations") or []],
                      jwks=[k["octets_text"].encode() for k in inputs.get("jwks") or []])
    if inputs.get("credential"):
        opts.credential = inputs["credential"]["octets_text"].encode()
    if inputs.get("revocation_list"):
        lst = inputs["revocation_list"]
        opts.revocation_list = cb.RevocationList(
            json.dumps(lst["declaration"]).encode(), lst["octets_text"].encode(), _time(case["pins"]["evaluation_time"])
        )
    methods = case["pins"].get("verification_policy", {}).get("credential_methods_implemented", [])
    issuers = case["pins"].get("trust_policy", {}).get("credential_issuers", [])
    opts.credential_verifiers = {m: _vector_credential(issuers) for m in methods}
    return cb.verify(inputs["binding"]["octets_text"].encode(), times, opts), keys


def test_corpus_size():
    assert len(CASES) == 105


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_vectors(case):
    report, keys = _run(case)
    want = case["expected"]["binding"]
    # A malformed JWT binding (CB §3.4) names no claim and has no digest: null in the vectors.
    assert (report.claim or None) == want["claim"]
    assert (report.binding_digest or None) == want["binding_digest"]
    if case["inputs"]["binding"]["media_type"] == "application/jwt":
        assert list(report.keys) == want.get("keys", [])  # none until the P-256 key is known (CB §3.4)
        if "keys" in want:
            # The halves are under two Ed25519 keys, so check the JWT's own pair (a p256 key and
            # an ed25519 key) in both orders: it applies exactly when the properties say so (§6.2).
            p, (k0, k1) = want["properties"], want["keys"]
            own = (p["controller_binding_form"] == p["controller_binding_signatures"]
                   == p["controller_binding_window"] == "PASS" and p["controller_binding_revocation"] != "FAIL")
            assert report.binds_pair(k1, k0) and report.binds_pair(k0, k1)
            assert report.applies_to(k1, k0) == report.applies_to(k0, k1) == own
    assert report.properties == want["properties"]
    assert report.binds_pair(*keys) == want["binds_pair"]
    assert report.applies_to(*keys) == want["applies"]
    assert report.proves == want["proves"]
    if report.revocation_list is not None:
        assert report.revocation_list.counts == (report.revocation_list.reason == "")
    got = report.revocation_list.to_dict() if report.revocation_list else None
    assert got == want.get("revocation_list")
    # satisfied_becomes belongs to the interop profile verifier, not to this module.
    wanted = {k: v for k, v in case["expected"]["issuer_independence"].items() if k != "satisfied_becomes"}
    assert cb.pair_independence(keys[0], keys[1], report) == wanted
    failed = sorted(p for p, s in report.properties.items() if s == cb.STATUS_FAIL)
    assert failed == sorted(case["expected"]["fails"])


def test_no_credential_verifier_is_not_checked():
    for case in CASES:
        if not case["inputs"].get("credential"):
            continue
        times = [_time(json.loads(h["octets_text"])["issued_at"]) for h in case["inputs"]["halves"]]
        report = cb.verify(
            case["inputs"]["binding"]["octets_text"].encode(),
            times,
            cb.Options(credential=case["inputs"]["credential"]["octets_text"].encode()),
        )
        assert report.properties[cb.PROPERTY_CREDENTIAL] == cb.STATUS_NOT_CHECKED, case["id"]
        assert report.applies() == case["expected"]["binding"]["applies"], case["id"]


# The BIP's own rows 5, 6 and 12 of test-vectors.csv (two valid, three invalid).
BIP340_ROWS = [
    ("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
     True),
    ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
     True),
    ("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
     False),
    ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
     False),
    ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "0000000000000000000000000000000000000000000000000000000000000000123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051",
     False),
]


@pytest.mark.parametrize("key,message,signature,valid", BIP340_ROWS)
def test_bip340_agrees_with_the_bips_vectors(key, message, signature, valid):
    assert cb.verify_bip340(bytes.fromhex(key), bytes.fromhex(message), bytes.fromhex(signature)) is valid


def test_not_json_is_a_form_failure():
    report = cb.verify(b"not json")
    assert report.properties == {cb.PROPERTY_FORM: cb.STATUS_FAIL}
    assert report.binding_digest == ""


# --- p256 (CB §3.3, §4.1) ----------------------------------------------------

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF

# x(R) >= n: the key is solved from the signature, so nobody holds its private key. The same
# triple is in the Go, TypeScript and Rust p256 tests.
X_R_WRAPS = (
    "023779ece93630d3ecb41ca8f3f81dafb23ceb56e8e48fe1b28f013da5184eb640",
    b"controller-binding-v0: x(R) >= n known-answer test",
    "00" * 31 + "03" + "00" * 31 + "01",
)


def test_p256_compares_x_of_r_mod_n():
    key, message, sig = X_R_WRAPS
    assert cb.verify_p256(bytes.fromhex(key), message, bytes.fromhex(sig))
    assert not cb.verify_p256(bytes.fromhex(key), message + b".", bytes.fromhex(sig))


def test_p256_x_of_r_wraps_agrees_with_cryptography():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    key, message, sig = X_R_WRAPS
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(key))
    public.verify(encode_dss_signature(int(sig[:64], 16), int(sig[64:], 16)), message, ec.ECDSA(hashes.SHA256()))


def test_p256_point_refuses_what_is_not_a_compressed_point():
    key = bytes.fromhex(X_R_WRAPS[0])
    assert cb.p256_point(key) is not None
    assert cb.p256_point(b"\x04" + key[1:]) is None  # wrong prefix
    assert cb.p256_point(key[:-1]) is None  # wrong length
    # x = p + 5 is refused, never reduced: x = 5 is on the curve.
    assert cb.p256_point(b"\x02" + (5).to_bytes(32, "big")) is not None
    assert cb.p256_point(b"\x02" + (P256_P + 5).to_bytes(32, "big")) is None


def _case(cid):
    return next(c for c in CASES if c["id"] == cid)


def _bound_keys(case):
    return json.loads(case["inputs"]["binding"]["octets_text"])["keys"]


def test_a_p256_binding_applies_to_its_own_two_keys():
    """CB §6.2 through the pair API: valid-p256-key binds the half's Ed25519 key to the p256 key;
    for that pair it applies, a revocation by the p256 key stops it, and the same revocation with a
    high-S signature does not."""
    report, _ = _run(_case("valid-p256-key"))
    a, b = _bound_keys(_case("valid-p256-key"))
    assert report.binds_pair(a, b) and report.applies_to(b, a)
    report, _ = _run(_case("p256-revoked"))
    assert report.binds_pair(a, b) and not report.applies_to(a, b)
    report, _ = _run(_case("p256-revoked-high-s"))
    assert report.applies_to(a, b)
