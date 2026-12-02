"""Command-line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .checks import CHECKS
from .engine import ScanResult, compare, is_root, load_exceptions, run_checks
from .report import terminal, write_html, write_json, write_poam
from .runner import FixtureRunner, SystemRunner


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="macaudit",
        description="Audit a Mac against security controls mapped to NIST 800-53, NIST CSF 2.0 and CIS. Read-only.")
    p.add_argument("-o", "--output-dir", default="reports", help="where reports are written (default: reports/)")
    p.add_argument("--format", default="html,json,poam",
                   help="comma-separated: html, json, poam (default: all three)")
    p.add_argument("--baseline", metavar="JSON", help="earlier JSON report to compare against")
    p.add_argument("--exceptions", metavar="JSON", help="approved risk exceptions file")
    p.add_argument("--fast", action="store_true", help="skip slow checks (softwareupdate)")
    p.add_argument("--demo", choices=["before", "after"],
                   help="run against built-in sample data instead of this machine (works on any OS)")
    p.add_argument("--list", action="store_true", help="list all checks and their mappings, then exit")
    p.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never",
                   help="exit 1 if any open finding is at or above this severity (for CI)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"macaudit {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.list:
        for c in CHECKS:
            flags = " [sudo]" if c.requires_root else (" [slow]" if c.slow else "")
            print(f"{c.id}  {c.severity:<6}  {c.title}{flags}\n"
                  f"         800-53: {', '.join(c.nist_800_53)}  |  CSF: {', '.join(c.nist_csf)}  |  CIS §{c.cis_section}")
        return 0

    if args.demo:
        from .demo import fixtures
        runner = FixtureRunner(fixtures(hardened=args.demo == "after"))
        root = True
    else:
        if sys.platform != "darwin":
            print("macaudit audits macOS. On other systems, try:  python -m macaudit --demo before", file=sys.stderr)
            return 2
        runner = SystemRunner()
        root = is_root()

    try:
        exceptions = load_exceptions(args.exceptions)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Could not load exceptions: {exc}", file=sys.stderr)
        return 2

    result = run_checks(runner, is_root=root, include_slow=not args.fast, exceptions=exceptions)

    comparison = None
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as fh:
            comparison = compare(ScanResult.from_dict(json.load(fh)), result)

    color = not args.no_color and sys.stdout.isatty()
    print(terminal(result, color=color, comparison=comparison))

    formats = {f.strip() for f in args.format.split(",") if f.strip()}
    if formats:
        os.makedirs(args.output_dir, exist_ok=True)
        stamp = result.scanned_at[:19].replace(":", "").replace("T", "-")
        base = os.path.join(args.output_dir, f"macaudit-{stamp}")
        print()
        if "json" in formats:
            write_json(result, base + ".json", comparison)
            print(f"JSON   -> {base}.json")
        if "html" in formats:
            write_html(result, base + ".html", comparison)
            print(f"HTML   -> {base}.html")
        if "poam" in formats:
            n = write_poam(result, base + "-poam.csv")
            print(f"POA&M  -> {base}-poam.csv ({n} items)")

    if args.fail_on != "never":
        order = ["high", "medium", "low"]
        threshold = order[: order.index(args.fail_on) + 1]
        if any(f.status == "FAIL" and f.severity.lower() in threshold for f in result.findings):
            return 1
    return 0
