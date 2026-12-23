"""cll_source.py's `npm ci`: what npm said is printed, and only a network failure is tried again."""

import subprocess

import pytest

import cll_source


def npm(monkeypatch, *results):
    calls = []

    def run(argv, **_):
        calls.append(argv)
        code, said = results[len(calls) - 1]
        return subprocess.CompletedProcess(argv, code, said)

    monkeypatch.setattr(cll_source.subprocess, "run", run)
    return calls


def test_a_failure_prints_npm_and_is_not_repeated(monkeypatch):
    calls = npm(monkeypatch, (1, "npm error code ERESOLVE\n"))
    with pytest.raises(cll_source.Failed, match="ERESOLVE"):
        cll_source.npm_ci("installing", ".")
    assert len(calls) == 1


def test_a_network_error_is_tried_once_more(monkeypatch, capsys):
    calls = npm(monkeypatch, (1, "npm error code ECONNRESET\n"), (0, ""))
    cll_source.npm_ci("installing", ".")
    assert len(calls) == 2
    assert "ECONNRESET" in capsys.readouterr().err


def test_a_second_network_error_fails(monkeypatch):
    calls = npm(monkeypatch, (1, "npm error code E503\n"), (1, "npm error code ETIMEDOUT\n"))
    with pytest.raises(cll_source.Failed, match="ETIMEDOUT"):
        cll_source.npm_ci("installing", ".")
    assert len(calls) == 2


def test_a_network_word_elsewhere_in_the_output_is_not_a_network_error(monkeypatch):
    calls = npm(monkeypatch, (1, "npm error code EUSAGE\nnpm error log: /tmp/ECONNRESET/debug.log\n"))
    with pytest.raises(cll_source.Failed, match="EUSAGE"):
        cll_source.npm_ci("installing", ".")
    assert len(calls) == 1
