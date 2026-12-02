"""Command-line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .engine import (PLATFORMS, ScanResult, checks_for, compare, detect_platform, is_root,
                     load_exceptions, run_checks)
from .report import terminal, write_html, write_json, write_poam
from .runner import FixtureRunner, SystemRunner


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="endpointaudit",
        description="Audit a Mac or Windows PC against security controls mapped to NIST 800-53, "
                    "NIST CSF 2.0 and CIS. Read-only: nothing is changed.")
    p.add_argument("-o", "--output-dir", default="reports", help="where reports are written (default: reports/)")
    p.add_argument("--format", default="html,json,poam",
                   help="comma-separated: html, json, poam (default: all three)")
    p.add_argument("--baseline", metavar="JSON", help="earlier JSON report to compare against")
    p.add_argument("--exceptions", metavar="JSON", help="approved risk exceptions file")
    p.add_argument("--fast", action="store_true", help="skip slow checks (pending-update searches)")
    p.add_argument("--demo", choices=["before", "after"],
                   help="run against built-in sample data instead of this machine (works on any OS)")
    p.add_argument("--os", choices=PLATFORMS, dest="target_os",
                   help="platform for --demo and --list (default: this machine's OS, else macos)")
    p.add_argument("--list", action="store_true", help="list all checks and their mappings, then exit")
    p.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never",
                   help="exit 1 if any open finding is at or above this severity (for CI)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"endpointaudit {__version__}")
    return p


def _prepare_console() -> None:
    if os.name == "nt":
        os.system("")  # enables ANSI colour codes in the classic Windows console
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None) -> int:
    _prepare_console()
    args = build_parser().parse_args(argv)
    native = detect_platform(sys.platform)
    platform = args.target_os or native or "macos"

    if args.list:
        elevate = "admin" if platform == "windows" else "sudo"
        for c in checks_for(platform):
            flags = f" [{elevate}]" if c.requires_root else (" [slow]" if c.slow else "")
            print(f"{c.id}  {c.severity:<6}  {c.title}{flags}\n"
                  f"         800-53: {', '.join(c.nist_800_53)}  |  CSF: {', '.join(c.nist_csf)}  |  CIS §{c.cis_section}")
        return 0

    if args.demo:
        from .demo import fixtures, windows_fixtures
        hardened = args.demo == "after"
        runner = FixtureRunner(windows_fixtures(hardened) if platform == "windows" else fixtures(hardened))
        root = True
    else:
        if native is None:
            print("endpointaudit audits macOS and Windows. On other systems, try:  python3 -m endpointaudit --demo before",
                  file=sys.stderr)
            return 2
        if args.target_os and args.target_os != native:
            print(f"--os {args.target_os} only applies to --demo and --list; scanning this {native} machine.",
                  file=sys.stderr)
        platform = native
        runner = SystemRunner()
        root = is_root()

    try:
        exceptions = load_exceptions(args.exceptions)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Could not load exceptions: {exc}", file=sys.stderr)
        return 2

    result = run_checks(runner, is_root=root, include_slow=not args.fast, exceptions=exceptions,
                        platform=platform)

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
        base = os.path.join(args.output_dir, f"endpointaudit-{platform}-{stamp}")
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
