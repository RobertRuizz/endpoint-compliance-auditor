"""Runs checks, applies risk exceptions, scores results and diffs baselines."""
from __future__ import annotations

import datetime as dt
import json
import os
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional

from . import __version__
from .checks import CHECKS as MAC_CHECKS
from .core import SEVERITY_WEIGHT, Check, Status
from .windows import PS, PS_HOST, WINDOWS_CHECKS

PLATFORMS = ("macos", "windows")


def checks_for(platform: str) -> List[Check]:
    return WINDOWS_CHECKS if platform == "windows" else MAC_CHECKS


@dataclass
class Finding:
    id: str
    title: str
    category: str
    severity: str
    status: str
    evidence: str
    rationale: str
    remediation: str
    nist_800_53: List[str]
    nist_csf: List[str]
    cis_section: str
    exception: Optional[Dict[str, str]] = None


@dataclass
class ScanResult:
    tool_version: str
    scanned_at: str
    host: Dict[str, str]
    findings: List[Finding]
    summary: Dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ScanResult":
        return cls(d["tool_version"], d["scanned_at"], d["host"],
                   [Finding(**f) for f in d["findings"]], d.get("summary", {}))


# --------------------------------------------------------------------------

def host_info(runner, platform: str = "macos") -> Dict[str, str]:
    if platform == "windows":
        r = runner.run(PS + [PS_HOST])
        try:
            d = json.loads(r.output) if r.ok else {}
        except ValueError:
            d = {}
        return {
            "platform": "windows",
            "hostname": d.get("host") or "unknown",
            "os_version": f"{d.get('os') or 'Windows'} ({d.get('version') or 'unknown build'})",
            "model": d.get("model") or "unknown",
            "arch": d.get("arch") or "unknown",
            "user": d.get("user") or "unknown",
        }

    def out(cmd):
        r = runner.run(cmd)
        return r.output.strip() if r.ok else "unknown"
    return {
        "platform": "macos",
        "hostname": out(["scutil", "--get", "ComputerName"]),
        "os_version": f"macOS {out(['sw_vers', '-productVersion'])} ({out(['sw_vers', '-buildVersion'])})",
        "model": out(["sysctl", "-n", "hw.model"]),
        "arch": out(["uname", "-m"]),
        "user": out(["whoami"]),
    }


def load_exceptions(path: Optional[str]) -> Dict[str, Dict[str, str]]:
    """Exceptions file format (JSON):
    {"MAC-024": {"justification": "...", "approved_by": "...", "expires": "2027-06-30"}}"""
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    for cid, exc in data.items():
        missing = {"justification", "approved_by", "expires"} - set(exc)
        if missing:
            raise ValueError(f"Exception for {cid} is missing: {', '.join(sorted(missing))}")
    return data


def run_checks(runner, *, is_root: bool, include_slow: bool = True,
               exceptions: Optional[Dict[str, Dict[str, str]]] = None,
               checks: Optional[Iterable[Check]] = None, platform: str = "macos",
               today: Optional[dt.date] = None) -> ScanResult:
    exceptions = exceptions or {}
    today = today or dt.date.today()
    checks = checks_for(platform) if checks is None else checks
    elevate = ("Requires Administrator; re-run from an elevated terminal" if platform == "windows"
               else "Requires sudo; re-run with `sudo` to evaluate")
    findings: List[Finding] = []

    for c in checks:
        if c.requires_root and not is_root:
            status, evidence = Status.SKIPPED, elevate
        elif c.slow and not include_slow:
            status, evidence = Status.SKIPPED, "Slow check skipped (--fast)"
        else:
            try:
                status, evidence = c.test(runner)
            except Exception as exc:  # a broken check must never sink the scan
                status, evidence = Status.ERROR, f"{type(exc).__name__}: {exc}"

        exc_record = None
        if status == Status.FAIL and c.id in exceptions:
            exc_record = dict(exceptions[c.id])
            expires = dt.date.fromisoformat(exc_record["expires"])
            if expires >= today:
                status = Status.RISK_ACCEPTED
            else:
                exc_record["note"] = f"Exception expired {expires.isoformat()}; finding is open again"

        findings.append(Finding(
            id=c.id, title=c.title, category=c.category, severity=c.severity,
            status=status, evidence=evidence, rationale=c.rationale, remediation=c.remediation,
            nist_800_53=list(c.nist_800_53), nist_csf=list(c.nist_csf), cis_section=c.cis_section,
            exception=exc_record,
        ))

    result = ScanResult(
        tool_version=__version__,
        scanned_at=dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        host=host_info(runner, platform),
        findings=findings,
    )
    result.summary = summarize(findings)
    return result


def summarize(findings: List[Finding]) -> Dict[str, object]:
    counts = {s: 0 for s in (Status.PASS, Status.FAIL, Status.RISK_ACCEPTED,
                             Status.MANUAL, Status.SKIPPED, Status.ERROR)}
    for f in findings:
        counts[f.status] = counts.get(f.status, 0) + 1

    scored = [f for f in findings if f.status in Status.SCORED]
    passed = [f for f in scored if f.status == Status.PASS]
    w_total = sum(SEVERITY_WEIGHT[f.severity] for f in scored)
    w_pass = sum(SEVERITY_WEIGHT[f.severity] for f in passed)

    open_by_sev = {s: 0 for s in SEVERITY_WEIGHT}
    for f in findings:
        if f.status == Status.FAIL:
            open_by_sev[f.severity] += 1

    return {
        "counts": counts,
        "evaluated": len(scored),
        # risk-weighted: a failed High control costs three times a failed Low control
        "score": round(100 * w_pass / w_total, 1) if w_total else 0.0,
        "pass_rate": round(100 * len(passed) / len(scored), 1) if scored else 0.0,
        "open_by_severity": open_by_sev,
        "rating": rating(open_by_sev),
    }


def rating(open_by_sev: Dict[str, int]) -> str:
    if open_by_sev["High"] >= 2:
        return "High Risk"
    if open_by_sev["High"] == 1 or open_by_sev["Medium"] >= 3:
        return "Elevated Risk"
    if open_by_sev["Medium"] or open_by_sev["Low"]:
        return "Moderate Risk"
    return "Low Risk"


def compare(baseline: ScanResult, current: ScanResult) -> Dict[str, object]:
    """What changed between two scans: remediated, regressed, unchanged-open."""
    before = {f.id: f for f in baseline.findings}
    fixed, regressed, still_open = [], [], []
    for f in current.findings:
        b = before.get(f.id)
        if not b:
            continue
        if b.status == Status.FAIL and f.status == Status.PASS:
            fixed.append(f.id)
        elif b.status == Status.PASS and f.status == Status.FAIL:
            regressed.append(f.id)
        elif b.status == Status.FAIL and f.status == Status.FAIL:
            still_open.append(f.id)
    return {
        "baseline_scanned_at": baseline.scanned_at,
        "baseline_score": baseline.summary.get("score"),
        "current_score": current.summary.get("score"),
        "score_delta": round(float(current.summary.get("score", 0)) - float(baseline.summary.get("score", 0)), 1),
        "remediated": fixed,
        "regressed": regressed,
        "still_open": still_open,
    }


def is_root() -> bool:
    """True for root on macOS, or an elevated (Run as Administrator) process on Windows."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def detect_platform(sys_platform: str) -> Optional[str]:
    if sys_platform == "darwin":
        return "macos"
    if sys_platform.startswith("win"):
        return "windows"
    return None
