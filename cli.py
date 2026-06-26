"""ModelGuard command-line interface.

Usage:
    modelguard scan path/to/model.pkl
    modelguard scan models/ --fail-on CRITICAL
    modelguard scan model.pt --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from modelguard import __version__
from modelguard.policy import Policy, evaluate
from modelguard.scanners.pickle_scanner import ScanResult, Severity, scan_file

_MODEL_SUFFIXES = (".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt")

# ANSI colors (no dependency). Disabled automatically when not a TTY.
_COLORS = {
    Severity.CRITICAL: "\033[1;91m",
    Severity.HIGH: "\033[91m",
    Severity.MEDIUM: "\033[93m",
    Severity.LOW: "\033[94m",
    Severity.INFO: "\033[90m",
}
_RESET = "\033[0m"
_GREEN = "\033[92m"
_BOLD = "\033[1m"


def _c(text: str, color: str, use_color: bool) -> str:
    return f"{color}{text}{_RESET}" if use_color else text


def _collect_targets(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return [p for p in sorted(path.rglob("*")) if p.suffix.lower() in _MODEL_SUFFIXES]


def _print_human(results: list[ScanResult], use_color: bool) -> None:
    for result in results:
        if result.safe:
            print(f"  {_c('✓', _GREEN, use_color)} {result.path}  "
                  f"({result.scanned_streams} stream(s), no issues)")
            continue
        if result.error:
            print(f"  {_c('!', _COLORS[Severity.MEDIUM], use_color)} {result.path}  "
                  f"error: {result.error}")
            continue
        top = result.highest_severity
        print(f"  {_c('✗', _COLORS[top], use_color)} {_c(result.path, _BOLD, use_color)}  "
              f"[{_c(top.value, _COLORS[top], use_color)}]")
        for f in result.findings:
            tag = _c(f.severity.value.ljust(8), _COLORS[f.severity], use_color)
            loc = f"@{f.position}" if f.position >= 0 else ""
            print(f"      {tag} {f.opcode:<13} {f.message} {loc}")


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2

    use_color = sys.stdout.isatty() and not args.no_color
    targets = _collect_targets(target)

    if not targets:
        print(f"No model files found under {target} "
              f"(looked for {', '.join(_MODEL_SUFFIXES)}).")
        return 0

    results = [scan_file(p) for p in targets]

    if args.json:
        payload = {
            "version": __version__,
            "results": [r.to_dict() for r in results],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"\n{_BOLD if use_color else ''}ModelGuard {__version__}"
              f"{_RESET if use_color else ''} — scanned {len(targets)} file(s)\n")
        _print_human(results, use_color)

    policy = Policy(fail_on=Severity(args.fail_on.upper()))
    if args.policy:
        policy = Policy.from_file(args.policy)

    decision = evaluate(results, policy)

    if not args.json:
        verdict = (_c("PASS", _GREEN, use_color) if decision.passed
                   else _c("FAIL", _COLORS[Severity.CRITICAL], use_color))
        print(f"\nGate [{verdict}] — {decision.reason}\n")

    return 0 if decision.passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="modelguard",
        description="Scan ML model files for code-execution payloads before you load them.",
    )
    parser.add_argument("--version", action="version", version=f"modelguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a model file or directory.")
    scan.add_argument("target", help="Path to a model file or a directory of models.")
    scan.add_argument("--fail-on", default="HIGH",
                      choices=[s.value for s in Severity] + [s.value.lower() for s in Severity],
                      help="Minimum severity that fails the gate (default: HIGH).")
    scan.add_argument("--policy", help="Path to a policy file (overrides --fail-on).")
    scan.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    scan.add_argument("--no-color", action="store_true", help="Disable colored output.")
    scan.set_defaults(func=cmd_scan)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
