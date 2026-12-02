"""Canned macOS command output for demo mode and tests.

`hardened=False` models a typical personal Mac out of the box plus a few
risky changes; `hardened=True` models the same Mac after remediation.
"""
from __future__ import annotations

from typing import Dict, Tuple

FW = "/usr/libexec/ApplicationFirewall/socketfilterfw"
SU = "/Library/Preferences/com.apple.SoftwareUpdate"
LW = "/Library/Preferences/com.apple.loginwindow"

NETSTAT_HEADER = ("Active Internet connections (including servers)\n"
                  "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")


def _netstat(ports) -> str:
    body = "".join(f"tcp4       0      0  *.{p:<20} *.*                    LISTEN\n" for p in ports)
    body += "tcp4       0      0  127.0.0.1.631          *.*                    LISTEN\n"
    body += "tcp4       0      0  192.168.1.24.53122     17.57.146.20.5223      ESTABLISHED\n"
    return NETSTAT_HEADER + body


def fixtures(hardened: bool = False) -> Dict[str, Tuple[int, str]]:
    f: Dict[str, Tuple[int, str]] = {
        "scutil --get ComputerName": (0, "Demo-MacBook-Pro"),
        "sw_vers -productVersion": (0, "15.6"),
        "sw_vers -buildVersion": (0, "24G84"),
        "sysctl -n hw.model": (0, "Mac15,3"),
        "uname -m": (0, "arm64"),
        "whoami": (0, "demo"),
        "csrutil status": (0, "System Integrity Protection status: enabled."),
        "spctl --status": (0, "assessments enabled"),
        "id -Gn": (0, "staff everyone localaccounts _appserverusr admin _appserveradm _lpadmin"),
        f"defaults read {SU} AutomaticCheckEnabled": (0, "1"),
        f"defaults read {SU} CriticalUpdateInstall": (0, "1"),
        f"defaults read {SU} ConfigDataInstall": (0, "1"),
        "systemsetup -getusingnetworktime": (0, "Network Time: On"),
    }
    if not hardened:
        f.update({
            "fdesetup status": (0, "FileVault is Off."),
            f"{FW} --getglobalstate": (0, "Firewall is disabled. (State = 0)"),
            f"{FW} --getstealthmode": (0, "Firewall stealth mode is off"),
            f"defaults read {SU} AutomaticDownload": (0, "0"),
            f"defaults read {SU} AutomaticallyInstallMacOSUpdates": (0, "0"),
            "softwareupdate -l": (0, "Software Update Tool\n\nFinding available software\n"
                                     "Software Update found the following new or updated software:\n"
                                     "* Label: macOS Sequoia 15.7-24G222\n"
                                     "\tTitle: macOS Sequoia 15.7, Version: 15.7, Size: 1650000KiB, Recommended: YES, Action: restart,\n"),
            "netstat -an -p tcp": (0, _netstat([22, 445, 5000, 7000])),
            f"defaults read {LW} RetriesUntilHint": (0, "3"),
            "defaults -currentHost read com.apple.screensaver idleTime": (0, "3600"),
            "sysadminctl -screenLock status": (0, "2025-11-30 10:02:11.123 sysadminctl[4211:88112] screenLock delay is 300 seconds"),
            "cupsctl": (0, "_debug_logging=0\n_remote_admin=0\n_remote_any=0\n_share_printers=0\n_user_cancel_any=0"),
            "pmset -g": (0, "System-wide power settings:\nCurrently in use:\n standby              1\n womp                 1\n sleep                1"),
        })
    else:
        f.update({
            "fdesetup status": (0, "FileVault is On."),
            f"{FW} --getglobalstate": (0, "Firewall is enabled. (State = 1)"),
            f"{FW} --getstealthmode": (0, "Firewall stealth mode is on"),
            f"defaults read {SU} AutomaticDownload": (0, "1"),
            f"defaults read {SU} AutomaticallyInstallMacOSUpdates": (0, "1"),
            "softwareupdate -l": (0, "Software Update Tool\n\nFinding available software\nNo new software available."),
            "netstat -an -p tcp": (0, _netstat([])),
            f"defaults read {LW} RetriesUntilHint": (0, "0"),
            f"defaults read {LW} SHOWFULLNAME": (0, "1"),
            "defaults -currentHost read com.apple.screensaver idleTime": (0, "600"),
            "sysadminctl -screenLock status": (0, "2025-12-01 09:15:40.551 sysadminctl[912:20311] screenLock delay is immediate"),
            "cupsctl": (0, "_debug_logging=0\n_remote_admin=0\n_remote_any=0\n_share_printers=0\n_user_cancel_any=0"),
            "pmset -g": (0, "System-wide power settings:\nCurrently in use:\n standby              1\n womp                 0\n sleep                1"),
        })
    return f
