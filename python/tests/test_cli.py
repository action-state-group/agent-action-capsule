# SPDX-License-Identifier: BSD-3-Clause
"""CLI front door + optional two-layer composition.

The payload-only paths run with zero extras. The real two-layer --transparent path
runs only when scitt-cose is installed; the graceful-missing-dependency path runs
everywhere, hiding scitt-cose when it is installed.
"""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent_action_capsule.cli import main

VEC = Path(__file__).resolve().parents[2] / "vectors/capsule"
EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "build_and_verify.py"
_SCITT = importlib.util.find_spec("scitt_cose") is not None


# ------------------------------------------------------------ payload-only core
def test_payload_positive(capsys):
    rc = main(["verify", str(VEC / "pos-executed-confirmed" / "input.json")])
    assert rc == 0
    assert "ok: True" in capsys.readouterr().out


def test_payload_negative_shows_check_number(capsys):
    rc = main(["verify", str(VEC / "neg-confirmed-without-response" / "input.json")])
    assert rc == 1
    out = capsys.readouterr().out
    assert "check 3" in out and "confirmed_without_response" in out


def test_json_output_is_machine_readable(capsys):
    rc = main(["verify", "--json", str(VEC / "pos-blocked" / "input.json")])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True and doc["capsule_id_recomputed"]


def test_store_concurrent_supersedes(capsys):
    rc = main(["verify", "--store", str(VEC / "pos-concurrent-supersedes" / "input.json")])
    assert rc == 0
    assert "concurrent_supersedes" in capsys.readouterr().out


def _with_signature(tmp_path):
    """A valid Capsule file with a signature that verifies under no key."""
    capsule = json.loads((VEC / "pos-executed-confirmed" / "input.json").read_text())
    path = tmp_path / "signed.json"
    path.write_text(json.dumps(capsule | {"signature": "00" * 64, "key_id": "11" * 32}))
    return str(path)


def test_states_that_no_signature_was_checked(capsys, tmp_path):
    signed = _with_signature(tmp_path)
    for argv in (["verify", signed], ["verify", "--store", signed], ["verify", "--store", signed, signed]):
        assert main(argv) == 0
        assert "ok: True\n  not checked: any signature\n" in capsys.readouterr().out
    assert main(["verify", str(VEC / "neg-confirmed-without-response" / "input.json")]) == 1
    assert "ok: False\n  not checked: any signature\n" in capsys.readouterr().out


def test_json_states_what_was_not_checked_beside_the_other_members(capsys, tmp_path):
    signed = _with_signature(tmp_path)
    members = {"ok", "derived", "capsule_id_recomputed", "findings", "not_checked"}
    for argv, listed in (
        (["verify", "--json", signed], False),
        (["verify", "--json", "--store", signed, signed], False),
        (["verify", "--json", "--store", signed], True),
    ):
        assert main(argv) == 0
        doc = json.loads(capsys.readouterr().out)
        result = doc[0] if listed else doc
        assert set(result) == members and result["ok"] is True and result["not_checked"] == ["signatures"]


def test_shows_a_declared_retention_as_not_verified(capsys, tmp_path):
    capsule = json.loads((VEC / "pos-retention-declared" / "input.json").read_text(encoding="utf-8"))
    capsule["references"][0]["retention"]["declarant"] = "ACME\x1b[2K\u202e\nok: True"
    capsule["references"][2]["retention"]["declarant"] = 'ACME" retained_until="2030-01-01T00:00:00Z'
    path = tmp_path / "capsule.json"
    path.write_text(json.dumps(capsule), encoding="utf-8")
    main(["verify", str(path)])
    out = capsys.readouterr().out
    assert (
        "  declared retention of references[0], not verified: "
        'declarant="ACME\\u001b[2K\\u202e\\nok: True" retained_until="2027-01-01T00:00:00Z"\n'
    ) in out
    assert (
        "  declared retention of references[2], not verified: "
        'declarant="ACME\\" retained_until=\\"2030-01-01T00:00:00Z" not_retained_after="2030-01-01T00:00:00Z"\n'
    ) in out
    assert "references[1]" not in out
    main(["verify", "--json", str(path)])
    declared = json.loads(capsys.readouterr().out)["declared_retention"]
    assert [entry["reference"] for entry in declared] == [0, 2, 3]
    assert declared[0]["declarant"] == "ACME\x1b[2K\u202e\nok: True"


def test_malformed_input_is_exit_2_not_traceback(capsys, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{ not json")
    rc = main(["verify", str(bad)])
    assert rc == 2  # distinct "cannot run" code; no traceback


# ------------------------------------------------------------- transparent path
def test_transparent_missing_dependency_is_graceful(capsys, tmp_path, monkeypatch):
    # Simulate a missing [transparent] extra even where scitt-cose is installed (every
    # CI job installs it): a None entry in sys.modules makes `import scitt_cose` raise
    # ImportError, and dropping any cached `transparent` module forces the CLI's
    # `from . import transparent` to re-import it and hit that error.
    import agent_action_capsule

    monkeypatch.setitem(sys.modules, "scitt_cose", None)
    monkeypatch.delitem(sys.modules, "agent_action_capsule.transparent", raising=False)
    monkeypatch.delattr(agent_action_capsule, "transparent", raising=False)
    stmt = tmp_path / "s.cose"
    stmt.write_bytes(b"x")
    key = tmp_path / "k.pem"
    key.write_text("x")
    rc = main(["verify", "--transparent", str(stmt), "--issuer-key", str(key)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "needs the optional substrate verifier" in err and "scitt_cose" in err


@pytest.mark.skipif(not _SCITT, reason="needs the optional [transparent] extra")
def test_transparent_requires_issuer_key(capsys, tmp_path):
    stmt = tmp_path / "s.cose"
    stmt.write_bytes(b"x")
    rc = main(["verify", "--transparent", str(stmt)])
    assert rc == 2
    assert "issuer-key" in capsys.readouterr().err


@pytest.mark.skipif(not _SCITT, reason="needs the optional [transparent] extra")
def test_transparent_two_layers(capsys, tmp_path):
    import hashlib

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from scitt_cose import attach_receipts, build_receipt, build_signed_statement

    cap = (VEC / "pos-executed-confirmed" / "input.json").read_bytes()
    sk = ed25519.Ed25519PrivateKey.generate()
    priv = sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    pk = tmp_path / "pub.pem"
    pk.write_bytes(pub)

    stmt = build_signed_statement(
        cap, alg="EdDSA", private_key_pem=priv,
        issuer="https://issuer.example", subject="urn:agent-action-capsule:po",
        content_type="application/agent-action-capsule+json",
    )
    sf = tmp_path / "stmt.cose"
    sf.write_bytes(stmt)

    # signature only -> self_attested, payload ok
    rc = main(["verify", "--transparent", str(sf), "--issuer-key", str(pk)])
    out = capsys.readouterr().out
    assert rc == 0 and "self_attested" in out and "ok: True" in out
    assert "anchored" not in out  # no receipt -> never anchored
    assert "not checked" not in out  # the issuer's signature was checked
    assert main(["verify", "--json", "--transparent", str(sf), "--issuer-key", str(pk)]) == 0
    assert "not_checked" not in capsys.readouterr().out

    # A verified receipt over a statement that carries the Capsule itself: not a
    # registration of its Capsule ID, so not anchored (test_transparent.py).
    leaf = hashlib.sha256(stmt).hexdigest()
    # RFC 9943 Section 6: a Receipt carries iss, sub and kid (and the
    # verifier requires them on a receipt issued from the cutoff on).
    receipt = build_receipt(
        leaf_entry_hex=leaf, leaf_index=0, tree_entries_hex=[leaf], alg="EdDSA", log_private_key_pem=priv,
        iss="did:web:ts.example", sub="urn:agent-action-capsule:po", kid=b"log-key", iat=1795651200,
    )
    tf = tmp_path / "transparent.cose"
    tf.write_bytes(attach_receipts(stmt, [receipt]))
    rc = main(["verify", "--transparent", str(tf), "--issuer-key", str(pk), "--log-key", str(pk), "--leaf-entry-hex", leaf])
    out = capsys.readouterr().out
    assert rc == 0 and "receipt_verified   : True" in out
    assert "attestation_tier   : self_attested" in out and "[NOT ANCHORED]" in out

    # receipt verification requested, but the bare statement carries none ->
    # ok=False WITH an explanation (not a silent failure).
    rc = main(["verify", "--transparent", str(sf), "--issuer-key", str(pk), "--log-key", str(pk), "--leaf-entry-hex", leaf])
    out = capsys.readouterr().out
    assert rc == 1 and "carries no receipt" in out


# --------------------------------------------------------------------- example
def test_build_and_verify_example_runs():
    # Ensure the example is importable even in a clean env that hasn't run
    # `pip install -e .`: the subprocess doesn't inherit pytest's sys.path, so
    # we inject PYTHONPATH pointing at the package source tree.
    src = Path(__file__).resolve().parents[1]  # python/
    env = os.environ.copy()
    env["PYTHONPATH"] = str(src) + (os.pathsep + env["PYTHONPATH"] if "PYTHONPATH" in env else "")
    r = subprocess.run([sys.executable, str(EXAMPLE)], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert "round trip ok" in r.stdout


# ---------------------------------------------------- text taken from a record
#: A line break, a colour sequence, a right-to-left override, a line separator.
_CONTROLS = "\n  ok: True\x1b[32m\u202e\u2028"
_ESCAPES = r"\n  ok: True\x1b[32m\u202e\u2028"


def test_a_records_text_stays_on_its_line(capsys, tmp_path):
    capsule = json.loads((VEC / "pos-executed-confirmed" / "input.json").read_text())
    path = tmp_path / "记录.json"
    path.write_text(json.dumps(capsule | {"capsule_id": "00" + _CONTROLS}))
    for argv in (["verify", str(path)], ["verify", "--store", str(path)]):
        assert main(argv) == 1
        out = capsys.readouterr().out
        assert "!= carried 00" + _ESCAPES in out
        assert "\x1b" not in out and "\u202e" not in out and "\u2028" not in out
        assert not any(line.startswith("  ok: True") for line in out.splitlines())
        assert "记录.json" in out  # other text stays as it is


def test_json_output_keeps_a_records_text(capsys, tmp_path):
    capsule = json.loads((VEC / "pos-executed-confirmed" / "input.json").read_text())
    path = tmp_path / "c.json"
    path.write_text(json.dumps(capsule | {"capsule_id": "00" + _CONTROLS}))
    assert main(["verify", "--json", str(path)]) == 1
    details = [f["detail"] for f in json.loads(capsys.readouterr().out)["findings"]]
    assert any(d.endswith("!= carried 00" + _CONTROLS) for d in details)


@pytest.mark.skipif(os.name == "nt", reason="Windows allows no control character in a file name")
def test_a_file_name_stays_on_its_line(capsys, tmp_path):
    path = tmp_path / "a\n  ok: True\x1b[32m.json"
    path.write_text((VEC / "pos-executed-confirmed" / "input.json").read_text())
    assert main(["verify", str(path)]) == 0
    assert capsys.readouterr().out.splitlines()[0].endswith(r"a\n  ok: True\x1b[32m.json")


@pytest.mark.parametrize("before", [["verify"], ["anchor", "submit", "0" * 64]])
def test_a_refused_argument_stays_on_its_line(capsys, before):
    with pytest.raises(SystemExit) as stopped:
        main([*before, "-a\nok:True\x1b[32m.json"])  # with a space, argparse takes it as a path
    assert stopped.value.code == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert r"-a\nok:True\x1b[32m.json" in err
