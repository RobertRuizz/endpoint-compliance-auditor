"""Command execution layer.

Every check talks to the OS only through a Runner, which makes the checks
testable on any platform: tests and demo mode swap in a FixtureRunner that
returns canned macOS output instead of executing anything.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from typing import Dict, List, Tuple


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: str  # stdout + stderr, stripped

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class SystemRunner:
    """Runs real commands. No shell is ever invoked (no injection surface),
    and results are cached so shared commands like netstat run once."""

    def __init__(self) -> None:
        self._cache: Dict[Tuple[str, ...], CommandResult] = {}

    def run(self, cmd: List[str], timeout: int = 30) -> CommandResult:
        key = tuple(cmd)
        if key in self._cache:
            return self._cache[key]
        try:
            # stdin=DEVNULL: no tool may ever block waiting for input (e.g. a password prompt).
            # errors="replace": Windows tools can emit OEM code-page bytes; never crash on decoding.
            proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                                  stdin=subprocess.DEVNULL, timeout=timeout)
            result = CommandResult(proc.returncode, (proc.stdout + proc.stderr).strip())
        except FileNotFoundError:
            result = CommandResult(127, f"command not found: {cmd[0]}")
        except subprocess.TimeoutExpired:
            result = CommandResult(124, f"timed out after {timeout}s")
        self._cache[key] = result
        return result


class FixtureRunner:
    """Returns canned output keyed by the joined command string.
    Unknown commands behave like a missing `defaults` key (exit 1)."""

    def __init__(self, fixtures: Dict[str, Tuple[int, str]]) -> None:
        self.fixtures = fixtures
        self.calls: List[str] = []

    def run(self, cmd: List[str], timeout: int = 30) -> CommandResult:
        key = " ".join(cmd)
        self.calls.append(key)
        code, out = self.fixtures.get(key, (1, "The domain/default pair does not exist"))
        return CommandResult(code, out)
