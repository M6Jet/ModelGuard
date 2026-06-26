"""Policy engine: turn scan results into a pass/fail deploy gate.

This is what makes ModelGuard a CI/CD tool rather than just a scanner. A policy
defines the maximum severity allowed; anything at or above the threshold causes
the CLI to exit non-zero, which blocks a deployment in a GitHub Actions / GitLab
pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from modelguard.scanners.pickle_scanner import ScanResult, Severity

_SEVERITY_ORDER = list(Severity)  # CRITICAL is index 0 (most severe)


def _rank(sev: Severity) -> int:
    return _SEVERITY_ORDER.index(sev)


@dataclass
class Policy:
    """A deploy policy. ``fail_on`` is the least-severe level that still fails the gate."""

    fail_on: Severity = Severity.HIGH

    @classmethod
    def from_file(cls, path: str | Path) -> Policy:
        """Load a policy from a minimal YAML file: ``fail_on: CRITICAL``.

        Kept dependency-free with a tiny parser so the scaffold installs with no
        extras. Swap for PyYAML once more policy fields land.
        """
        text = Path(path).read_text()
        fail_on = Severity.HIGH
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.lower().startswith("fail_on:"):
                value = line.split(":", 1)[1].strip().strip("'\"").upper()
                fail_on = Severity(value)
        return cls(fail_on=fail_on)


@dataclass
class GateDecision:
    passed: bool
    reason: str
    blocking_findings: int


def evaluate(results: list[ScanResult], policy: Policy) -> GateDecision:
    """Decide whether the scanned models pass the policy gate."""
    threshold = _rank(policy.fail_on)
    blocking = 0
    errored = 0

    for result in results:
        if result.error:
            errored += 1
        for finding in result.findings:
            if _rank(finding.severity) <= threshold:
                blocking += 1

    if errored:
        return GateDecision(
            passed=False,
            reason=f"{errored} file(s) could not be scanned; failing closed.",
            blocking_findings=blocking,
        )
    if blocking:
        return GateDecision(
            passed=False,
            reason=f"{blocking} finding(s) at or above {policy.fail_on.value}.",
            blocking_findings=blocking,
        )
    return GateDecision(
        passed=True,
        reason="No findings at or above threshold.",
        blocking_findings=0,
    )
