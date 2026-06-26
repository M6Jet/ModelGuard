"""Tests for the pickle scanner and policy gate.

The malicious sample is generated at test time via ``__reduce__`` so we never
commit a weaponized binary to the repo, but we still prove the scanner catches
a real RCE payload.
"""

from __future__ import annotations

import pickle
import pickletools  # noqa: F401  (kept for parity with scanner internals)
from pathlib import Path

import pytest

from modelguard.policy import Policy, evaluate
from modelguard.scanners.pickle_scanner import Severity, scan_file, scan_stream


class _Evil:
    """A class whose unpickling would run `echo pwned`. We never unpickle it."""

    def __reduce__(self):
        import os
        return (os.system, ("echo pwned",))


def _write_pickle(obj, path: Path) -> Path:
    with open(path, "wb") as fh:
        pickle.dump(obj, fh)
    return path


def test_detects_malicious_reduce_payload(tmp_path: Path):
    evil_path = _write_pickle(_Evil(), tmp_path / "evil.pkl")
    result = scan_file(evil_path)

    assert not result.safe
    assert result.highest_severity == Severity.CRITICAL
    opcodes = {f.opcode for f in result.findings}
    assert "REDUCE" in opcodes
    # os.system serializes as posix.system (or nt.system on Windows) — both are flagged
    assert any(
        ("posix" in f.message or "nt" in f.message or "system" in f.message)
        for f in result.findings
    )


def test_clean_model_passes(tmp_path: Path):
    clean = {"weights": [0.1, 0.2, 0.3], "bias": 0.0, "labels": ["a", "b"]}
    clean_path = _write_pickle(clean, tmp_path / "clean.pkl")
    result = scan_file(clean_path)

    assert result.safe
    assert result.findings == []
    assert result.scanned_streams == 1


def test_missing_file_reports_error():
    result = scan_file("does/not/exist.pkl")
    assert result.error == "file not found"
    assert not result.safe


def test_scan_stream_matches_scan_file(tmp_path: Path):
    evil_path = _write_pickle(_Evil(), tmp_path / "evil.pkl")
    with open(evil_path, "rb") as fh:
        stream_result = scan_stream(fh, label="upload")
    assert not stream_result.safe
    assert stream_result.highest_severity == Severity.CRITICAL


def test_policy_gate_blocks_critical(tmp_path: Path):
    evil_path = _write_pickle(_Evil(), tmp_path / "evil.pkl")
    result = scan_file(evil_path)
    decision = evaluate([result], Policy(fail_on=Severity.CRITICAL))
    assert decision.passed is False
    assert decision.blocking_findings >= 1


def test_policy_gate_passes_clean(tmp_path: Path):
    clean_path = _write_pickle({"ok": True}, tmp_path / "clean.pkl")
    result = scan_file(clean_path)
    decision = evaluate([result], Policy(fail_on=Severity.HIGH))
    assert decision.passed is True


def test_policy_fails_closed_on_scan_error():
    bad = scan_file("nope.pkl")
    decision = evaluate([bad], Policy(fail_on=Severity.CRITICAL))
    assert decision.passed is False


def test_policy_from_file(tmp_path: Path):
    policy_path = tmp_path / "policy.yml"
    policy_path.write_text("# deploy policy\nfail_on: CRITICAL\n")
    policy = Policy.from_file(policy_path)
    assert policy.fail_on == Severity.CRITICAL


@pytest.mark.parametrize("threshold,expected_pass", [
    (Severity.CRITICAL, False),
    (Severity.HIGH, False),
])
def test_thresholds(tmp_path: Path, threshold, expected_pass):
    evil_path = _write_pickle(_Evil(), tmp_path / "evil.pkl")
    result = scan_file(evil_path)
    decision = evaluate([result], Policy(fail_on=threshold))
    assert decision.passed is expected_pass
