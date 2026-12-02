"""Security control checks for macOS.

Each Check pairs a technical test (a read-only macOS command) with the
governance metadata an auditor needs: severity, rationale, remediation, and
mappings to NIST SP 800-53 Rev. 5, NIST CSF 2.0 and the CIS macOS Benchmark
section the control falls under.

Every test is read-only. The tool never changes a system setting.
"""
from __future__ import annotations

import os
import re
from typing import List, Optional, Set

from .core import SEVERITY_WEIGHT, Check, Status, TestFn  # noqa: F401  (re-exported)
from .runner import CommandResult


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _defaults(runner, domain: str, key: str, current_host: bool = False) -> Optional[str]:
    """Read a preference key. Returns None when the key is not set."""
    cmd = ["defaults"] + (["-currentHost"] if current_host else []) + ["read", domain, key]
    res: CommandResult = runner.run(cmd)
    return res.output.strip() if res.ok else None


def _listening_ports(runner) -> Optional[Set[int]]:
    """TCP ports listening on a non-loopback address, parsed from netstat."""
    res = runner.run(["netstat", "-an", "-p", "tcp"])
    if not res.ok:
        return None
    ports: Set[int] = set()
    for line in res.output.splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[-1] != "LISTEN":
            continue
        local = parts[3]
        addr, _, port = local.rpartition(".")
        if not port.isdigit() or addr.startswith("127.") or addr == "::1":
            continue
        ports.add(int(port))
    return ports


def _port_closed(port: int, service: str) -> TestFn:
    def test(runner):
        ports = _listening_ports(runner)
        if ports is None:
            return Status.ERROR, "netstat could not be run"
        if port in ports:
            return Status.FAIL, f"{service} is listening on TCP {port} (reachable from the network)"
        return Status.PASS, f"Nothing is listening on TCP {port}"
    return test


def _all_keys_enabled(domain: str, keys: List[str], label: str) -> TestFn:
    """PASS if every key is 1, FAIL if any key is 0, MANUAL if keys are unset
    (macOS then falls back to its built-in default, which this tool can't see)."""
    def test(runner):
        values = {k: _defaults(runner, domain, k) for k in keys}
        off = [k for k, v in values.items() if v == "0"]
        unset = [k for k, v in values.items() if v is None]
        if off:
            return Status.FAIL, f"{label}: disabled ({', '.join(off)} = 0)"
        if unset:
            return Status.MANUAL, (f"{', '.join(unset)} not explicitly set; macOS default applies. "
                                   f"Verify in System Settings > General > Software Update > Automatic Updates")
        return Status.PASS, f"{label}: enabled ({', '.join(f'{k} = 1' for k in keys)})"
    return test


# --------------------------------------------------------------------------
# individual tests
# --------------------------------------------------------------------------

def t_filevault(r):
    res = r.run(["fdesetup", "status"])
    if "FileVault is On" in res.output:
        return Status.PASS, res.output.splitlines()[0]
    if "FileVault is Off" in res.output:
        return Status.FAIL, res.output.splitlines()[0]
    return Status.ERROR, res.output or "no output from fdesetup"


def t_sip(r):
    res = r.run(["csrutil", "status"])
    if re.search(r"status:\s*enabled", res.output):
        return Status.PASS, res.output.splitlines()[0]
    if "status:" in res.output:
        return Status.FAIL, res.output.splitlines()[0]
    return Status.ERROR, res.output or "no output from csrutil"


def t_gatekeeper(r):
    res = r.run(["spctl", "--status"])
    if "assessments enabled" in res.output:
        return Status.PASS, res.output
    if "assessments disabled" in res.output:
        return Status.FAIL, res.output
    return Status.ERROR, res.output or "no output from spctl"


FW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def t_firewall(r):
    res = r.run([FW, "--getglobalstate"])
    m = re.search(r"State = (\d)", res.output)
    if m:
        return (Status.PASS if m.group(1) in ("1", "2") else Status.FAIL), res.output
    low = res.output.lower()
    if "disabled" in low:
        return Status.FAIL, res.output
    if "enabled" in low:
        return Status.PASS, res.output
    return Status.ERROR, res.output or "no output from socketfilterfw"


def t_stealth(r):
    res = r.run([FW, "--getstealthmode"])
    low = res.output.lower()
    if "disabled" in low or low.endswith(" off") or "is off" in low:
        return Status.FAIL, res.output
    if "enabled" in low or "is on" in low:
        return Status.PASS, res.output
    return Status.ERROR, res.output or "no output from socketfilterfw"


SU = "/Library/Preferences/com.apple.SoftwareUpdate"


def _major(version: str) -> Optional[int]:
    m = re.match(r"(\d+)", version)
    return int(m.group(1)) if m else None


def t_up_to_date(r):
    res = r.run(["softwareupdate", "-l"], timeout=120)
    if "No new software available" in res.output:
        return Status.PASS, "No new software available"
    labels = [l.strip() for l in re.findall(r"\* Label: (.+)", res.output)]
    if not labels:
        return Status.ERROR, res.output[-300:] or "no output from softwareupdate"

    # A new major macOS release is an upgrade decision, not a missing patch.
    # Organizations commonly defer major upgrades while staying current on
    # security updates for the release they run, so upgrades are noted but not failed.
    current = _major(r.run(["sw_vers", "-productVersion"]).output)
    patches, upgrades = [], []
    for label in labels:
        m = re.match(r"macOS(?: [A-Za-z]+)? (\d+)[\d.]*", label)
        if m and current is not None and int(m.group(1)) > current:
            upgrades.append(label)
        else:
            patches.append(label)

    note = f" (major upgrade available, not counted: {'; '.join(upgrades)})" if upgrades else ""
    if patches:
        return Status.FAIL, f"{len(patches)} pending update(s): " + "; ".join(patches) + note
    return Status.PASS, "Current release is fully patched" + note


def t_guest(r):
    v = _defaults(r, "/Library/Preferences/com.apple.loginwindow", "GuestEnabled")
    if v == "1":
        return Status.FAIL, "GuestEnabled = 1"
    return Status.PASS, "Guest account disabled" + (" (GuestEnabled = 0)" if v == "0" else " (key not set; disabled by default)")


def t_autologin(r):
    v = _defaults(r, "/Library/Preferences/com.apple.loginwindow", "autoLoginUser")
    if v:
        return Status.FAIL, f"Automatic login is enabled for account '{v}'"
    return Status.PASS, "autoLoginUser not set"


def t_hints(r):
    v = _defaults(r, "/Library/Preferences/com.apple.loginwindow", "RetriesUntilHint")
    if v and v.isdigit() and int(v) > 0:
        return Status.FAIL, f"RetriesUntilHint = {v} (hint shown after {v} failed attempts)"
    return Status.PASS, "Password hints are not shown"


def t_loginwindow(r):
    v = _defaults(r, "/Library/Preferences/com.apple.loginwindow", "SHOWFULLNAME")
    if v == "1":
        return Status.PASS, "SHOWFULLNAME = 1 (name and password fields)"
    return Status.FAIL, "Login window shows a list of user accounts"


def t_idle(r):
    v = _defaults(r, "com.apple.screensaver", "idleTime", current_host=True)
    if v is None:
        return Status.MANUAL, "idleTime not set for this host; verify in System Settings > Lock Screen"
    if not v.isdigit():
        return Status.ERROR, f"Unexpected idleTime value: {v}"
    secs = int(v)
    if secs == 0:
        return Status.FAIL, "Screen saver never starts (idleTime = 0)"
    if secs > 1200:
        return Status.FAIL, f"Screen saver starts after {secs // 60} min (limit is 20)"
    return Status.PASS, f"Screen saver starts after {max(secs // 60, 1)} min"


def t_lock_delay(r):
    res = r.run(["sysadminctl", "-screenLock", "status"])
    out = res.output
    if "delay is immediate" in out:
        return Status.PASS, "Password required immediately after sleep or screen saver"
    m = re.search(r"delay is (\d+) seconds", out)
    if m:
        secs = int(m.group(1))
        status = Status.PASS if secs <= 5 else Status.FAIL
        return status, f"Password required {secs} seconds after sleep or screen saver"
    if "screenLock is off" in out:
        return Status.FAIL, "No password required after sleep or screen saver"
    return Status.MANUAL, "Could not read screen lock status; verify in System Settings > Lock Screen"


def t_bluetooth_sharing(r):
    v = _defaults(r, "com.apple.Bluetooth", "PrefKeyServicesEnabled", current_host=True)
    if v == "1":
        return Status.FAIL, "Bluetooth Sharing is on"
    return Status.PASS, "Bluetooth Sharing is off"


def t_internet_sharing(r):
    v = _defaults(r, "/Library/Preferences/SystemConfiguration/com.apple.nat", "NAT")
    if v and re.search(r"Enabled\s*=\s*1", v):
        return Status.FAIL, "Internet Sharing (NAT) is enabled"
    return Status.PASS, "Internet Sharing is off"


def t_printer_sharing(r):
    res = r.run(["cupsctl"])
    if "_share_printers=1" in res.output:
        return Status.FAIL, "_share_printers=1"
    if "_share_printers=0" in res.output:
        return Status.PASS, "_share_printers=0"
    return Status.MANUAL, "Could not read CUPS settings"


def t_wake_network(r):
    res = r.run(["pmset", "-g"])
    m = re.search(r"^\s*womp\s+(\d)", res.output, re.M)
    if m and m.group(1) == "1":
        return Status.FAIL, "Wake for network access is on (womp 1)"
    return Status.PASS, "Wake for network access is off" + ("" if m else " (not supported on this Mac)")


def t_admin(r):
    # Under sudo, evaluate the real user who invoked sudo, not root.
    user = os.environ.get("SUDO_USER")
    res = r.run(["id", "-Gn", user] if user else ["id", "-Gn"])
    if not res.ok:
        return Status.ERROR, res.output
    who = f"'{user}'" if user else "The account running this scan"
    if "admin" in res.output.split():
        return Status.FAIL, f"{who} is in the admin group"
    return Status.PASS, f"{who} is a standard user"


def t_time_sync(r):
    res = r.run(["systemsetup", "-getusingnetworktime"])
    if "Network Time: On" in res.output:
        return Status.PASS, res.output
    if "Network Time: Off" in res.output:
        return Status.FAIL, res.output
    return Status.ERROR, res.output or "no output from systemsetup"


# --------------------------------------------------------------------------
# catalog
# --------------------------------------------------------------------------

CIS1 = "1 - Install Updates, Patches and Additional Security Software"
CIS2 = "2 - System Settings"
CIS5 = "5 - System Access, Authentication and Authorization"

CHECKS: List[Check] = [
    # --- Data protection & platform integrity ---------------------------
    Check("MAC-001", "FileVault disk encryption is enabled", "Data Protection", "High",
          "A lost or stolen laptop without full-disk encryption exposes every file on it, which turns "
          "a hardware loss into a reportable data breach.",
          "System Settings > Privacy & Security > FileVault > Turn On. Store the recovery key with IT "
          "(or in a managed escrow), not on the Mac itself.",
          ("SC-28", "SC-28(1)"), ("PR.DS-01",), CIS2, t_filevault),
    Check("MAC-002", "System Integrity Protection (SIP) is enabled", "Platform Integrity", "High",
          "SIP stops even root-level malware from modifying protected system files and processes.",
          "Boot into Recovery (hold the power button on Apple silicon), open Terminal, run `csrutil enable`, restart.",
          ("SI-7", "AC-3"), ("PR.PS-01",), CIS5, t_sip),
    Check("MAC-003", "Gatekeeper is enabled", "Platform Integrity", "High",
          "Gatekeeper blocks unsigned and unnotarized apps, which is the main way commodity Mac malware gets installed.",
          "Run `sudo spctl --master-enable`, then set System Settings > Privacy & Security > "
          "Allow applications from to 'App Store and identified developers'.",
          ("CM-14", "SI-3"), ("PR.PS-05",), CIS2, t_gatekeeper),

    # --- Network protection ---------------------------------------------
    Check("MAC-004", "Application firewall is enabled", "Network Protection", "High",
          "The firewall blocks unsolicited inbound connections to apps and services, shrinking the attack surface "
          "on untrusted networks such as hotels, airports and coffee shops.",
          "System Settings > Network > Firewall > On.",
          ("SC-7",), ("PR.IR-01",), CIS2, t_firewall),
    Check("MAC-005", "Firewall stealth mode is enabled", "Network Protection", "Medium",
          "Stealth mode ignores probes such as ping and closed-port scans, so the Mac is harder to discover.",
          "System Settings > Network > Firewall > Options > Enable stealth mode.",
          ("SC-7", "CM-7"), ("PR.IR-01",), CIS2, t_stealth),

    # --- Patch management -----------------------------------------------
    Check("MAC-006", "Automatic update checks and downloads are enabled", "Patch Management", "High",
          "Unpatched software is one of the most common entry points for attackers; automatic checks keep the "
          "window between a patch's release and its install short.",
          "System Settings > General > Software Update > Automatic Updates: turn on "
          "'Check for updates' and 'Download new updates when available'.",
          ("SI-2", "SI-2(5)"), ("PR.PS-02", "ID.RA-01"), CIS1,
          _all_keys_enabled(SU, ["AutomaticCheckEnabled", "AutomaticDownload"], "Automatic check and download")),
    Check("MAC-007", "Security responses and system files install automatically", "Patch Management", "High",
          "Rapid Security Responses and XProtect/system data files deliver Apple's fastest fixes for actively "
          "exploited bugs and new malware signatures.",
          "System Settings > General > Software Update > Automatic Updates: turn on "
          "'Install Security Responses and system files'.",
          ("SI-2", "SI-3"), ("PR.PS-02",), CIS1,
          _all_keys_enabled(SU, ["CriticalUpdateInstall", "ConfigDataInstall"], "Security responses")),
    Check("MAC-008", "macOS updates install automatically", "Patch Management", "Medium",
          "Automatic installation removes reliance on the user to apply OS patches.",
          "System Settings > General > Software Update > Automatic Updates: turn on 'Install macOS updates'.",
          ("SI-2(5)",), ("PR.PS-02",), CIS1,
          _all_keys_enabled(SU, ["AutomaticallyInstallMacOSUpdates"], "Automatic macOS install")),
    Check("MAC-009", "No Apple software updates are pending", "Patch Management", "High",
          "Pending updates mean known, published vulnerabilities are still present on the system.",
          "System Settings > General > Software Update > Update Now, or run `softwareupdate -ia`.",
          ("SI-2", "RA-5"), ("PR.PS-02", "ID.RA-01"), CIS1, t_up_to_date, slow=True),

    # --- Remote access & sharing (least functionality) ------------------
    Check("MAC-010", "Remote Login (SSH) is disabled", "Remote Access", "High",
          "An exposed SSH service invites password-guessing attacks and is unnecessary on most endpoints.",
          "System Settings > General > Sharing > Remote Login > Off.",
          ("AC-17", "CM-7"), ("PR.IR-01", "PR.PS-01"), CIS2, _port_closed(22, "Remote Login (SSH)")),
    Check("MAC-011", "Screen Sharing is disabled", "Remote Access", "High",
          "VNC-based screen sharing grants full interactive control of the desktop to anyone with credentials.",
          "System Settings > General > Sharing > Screen Sharing > Off.",
          ("AC-17", "CM-7"), ("PR.IR-01",), CIS2, _port_closed(5900, "Screen Sharing (VNC)")),
    Check("MAC-012", "Remote Management (ARD) is disabled", "Remote Access", "High",
          "Apple Remote Desktop gives remote administrative control; it should only run when centrally managed.",
          "System Settings > General > Sharing > Remote Management > Off.",
          ("AC-17", "CM-7"), ("PR.IR-01",), CIS2, _port_closed(3283, "Remote Management (ARD)")),
    Check("MAC-013", "Remote Apple Events are disabled", "Remote Access", "Medium",
          "Remote Apple Events let other computers send AppleScript commands to this Mac.",
          "System Settings > General > Sharing > Remote Application Scripting > Off.",
          ("AC-17", "CM-7"), ("PR.IR-01",), CIS2, _port_closed(3031, "Remote Apple Events")),
    Check("MAC-014", "File Sharing (SMB) is disabled", "Sharing Services", "Medium",
          "File sharing exposes local folders to the network and is a common lateral-movement path.",
          "System Settings > General > Sharing > File Sharing > Off.",
          ("CM-7", "AC-3"), ("PR.IR-01", "PR.DS-01"), CIS2, _port_closed(445, "File Sharing (SMB)")),
    Check("MAC-015", "AirPlay Receiver is disabled", "Sharing Services", "Low",
          "AirPlay Receiver opens a listening network service that most work laptops never need.",
          "System Settings > General > AirDrop & Handoff > AirPlay Receiver > Off.",
          ("CM-7",), ("PR.PS-01",), CIS2, _port_closed(7000, "AirPlay Receiver")),
    Check("MAC-016", "Internet Sharing is disabled", "Sharing Services", "Medium",
          "Internet Sharing turns the Mac into a router and can bridge a secure network to an untrusted one.",
          "System Settings > General > Sharing > Internet Sharing > Off.",
          ("AC-4", "CM-7"), ("PR.IR-01",), CIS2, t_internet_sharing),
    Check("MAC-017", "Printer Sharing is disabled", "Sharing Services", "Low",
          "Printer sharing exposes the CUPS print service to the local network.",
          "System Settings > General > Sharing > Printer Sharing > Off.",
          ("CM-7",), ("PR.PS-01",), CIS2, t_printer_sharing),
    Check("MAC-018", "Bluetooth Sharing is disabled", "Sharing Services", "Low",
          "Bluetooth Sharing lets nearby devices browse or send files to this Mac.",
          "System Settings > General > Sharing > Bluetooth Sharing > Off.",
          ("AC-18", "CM-7"), ("PR.PS-01",), CIS2, t_bluetooth_sharing),
    Check("MAC-019", "Wake for network access is disabled", "Sharing Services", "Low",
          "Wake-on-LAN lets network traffic wake a sleeping Mac, extending its exposure window.",
          "System Settings > Battery (or Energy) > Options > Wake for network access > Never.",
          ("CM-7",), ("PR.PS-01",), CIS2, t_wake_network),

    # --- Identity & access ----------------------------------------------
    Check("MAC-020", "Guest account is disabled", "Identity & Access", "Medium",
          "A guest account allows unauthenticated, unattributable use of the computer.",
          "System Settings > Users & Groups > Guest User > Off.",
          ("AC-2", "IA-2"), ("PR.AA-01",), CIS2, t_guest),
    Check("MAC-021", "Automatic login is disabled", "Identity & Access", "High",
          "With automatic login, anyone who powers on the Mac is signed in, and on Macs without FileVault "
          "this skips authentication entirely.",
          "System Settings > Users & Groups > Automatically log in as > Off.",
          ("IA-2", "AC-3"), ("PR.AA-03",), CIS2, t_autologin),
    Check("MAC-022", "Password hints are disabled", "Identity & Access", "Medium",
          "Password hints help an attacker at the keyboard guess the password.",
          "Run `sudo defaults write /Library/Preferences/com.apple.loginwindow RetriesUntilHint -int 0`.",
          ("IA-6",), ("PR.AA-03",), CIS2, t_hints),
    Check("MAC-023", "Login window prompts for name and password", "Identity & Access", "Low",
          "Showing a list of accounts hands an attacker valid usernames.",
          "System Settings > Lock Screen > Show user name and photo... set Login window shows to 'Name and password'.",
          ("CM-6",), ("PR.AA-03",), CIS2, t_loginwindow),
    Check("MAC-024", "Daily-use account is not an administrator", "Identity & Access", "Medium",
          "Working as admin means any malware the user runs can make system-wide changes after one password prompt. "
          "Least privilege calls for a separate admin account used only for administration.",
          "Create a separate admin account, then remove admin rights from the daily account in "
          "System Settings > Users & Groups. Many individuals formally accept this risk instead (see exceptions).",
          ("AC-6", "AC-6(2)"), ("PR.AA-05",), CIS5, t_admin),

    # --- Session security -----------------------------------------------
    Check("MAC-025", "Screen saver starts within 20 minutes", "Session Security", "Medium",
          "An unattended unlocked session gives anyone nearby full access to the user's data and accounts.",
          "System Settings > Lock Screen > Start Screen Saver when inactive: 20 minutes or less.",
          ("AC-11",), ("PR.AA-03",), CIS2, t_idle),
    Check("MAC-026", "Password required immediately after sleep or screen saver", "Session Security", "Medium",
          "A grace period lets someone wake the Mac and get in without a password.",
          "System Settings > Lock Screen > Require password after screen saver begins or display is turned off: Immediately.",
          ("AC-11",), ("PR.AA-03",), CIS2, t_lock_delay),

    # --- Logging --------------------------------------------------------
    Check("MAC-027", "Network time synchronization is enabled", "Audit & Logging", "Medium",
          "Accurate clocks are required to correlate log events during an investigation.",
          "System Settings > General > Date & Time > Set time and date automatically > On.",
          ("AU-8",), ("PR.PS-04",), CIS2, t_time_sync, requires_root=True),
]

CHECKS_BY_ID = {c.id: c for c in CHECKS}
