"""Shared building blocks used by every platform's check catalog."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Tuple


class Status:
    PASS = "PASS"
    FAIL = "FAIL"
    MANUAL = "MANUAL"            # could not be determined automatically; verify by hand
    SKIPPED = "SKIPPED"          # needs sudo, or a slow check was skipped
    ERROR = "ERROR"              # the command failed unexpectedly
    RISK_ACCEPTED = "RISK ACCEPTED"  # FAIL covered by an approved, unexpired exception

    SCORED = (PASS, FAIL, RISK_ACCEPTED)


SEVERITY_WEIGHT = {"High": 3, "Medium": 2, "Low": 1}

TestFn = Callable[["object"], Tuple[str, str]]  # runner -> (status, evidence)


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    category: str
    severity: str
    rationale: str
    remediation: str
    nist_800_53: Tuple[str, ...]
    nist_csf: Tuple[str, ...]
    cis_section: str
    test: TestFn = field(repr=False)
    requires_root: bool = False
    slow: bool = False
