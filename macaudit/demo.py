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


# --------------------------------------------------------------------------
# Windows
# --------------------------------------------------------------------------

def windows_fixtures(hardened: bool = False) -> Dict[str, Tuple[int, str]]:
    """`hardened=False` models a typical home gaming PC; `True` the same PC after remediation."""
    import json as _json

    from . import windows as W

    f: Dict[str, Tuple[int, str]] = {}

    def ps(script: str, obj) -> None:
        f[" ".join(W.PS + [script])] = (0, _json.dumps(obj))

    def reg(key: str, name: str, value, kind: str = "REG_DWORD") -> None:
        if value is None:
            f[" ".join(W.reg_cmd(key, name))] = (1, "ERROR: The system was unable to find the specified registry key or value.")
            return
        data = hex(value) if kind == "REG_DWORD" else value
        f[" ".join(W.reg_cmd(key, name))] = (0, f"\r\n{key}\r\n    {name}    {kind}    {data}\r\n")

    H = W.HKLM
    ps(W.PS_HOST, {"host": "DEMO-GAMING-PC", "os": "Microsoft Windows 11 Pro", "version": "10.0.26100",
                   "model": "MS-7D25", "arch": "AMD64", "user": "demo"})
    ps(W.PS_FIREWALL, [{"Name": "Domain", "Enabled": "True"}, {"Name": "Private", "Enabled": "True"},
                       {"Name": "Public", "Enabled": "True"}])
    ps(W.PS_ACCOUNTS, [{"Name": "Administrator", "Enabled": False, "Sid": "S-1-5-21-111-222-333-500"},
                       {"Name": "Guest", "Enabled": False, "Sid": "S-1-5-21-111-222-333-501"}])
    f["whoami /groups"] = (0, "BUILTIN\\Administrators  Alias  S-1-5-32-544  Group used for deny only")
    reg(W.POL_SYS, "EnableLUA", 1)
    reg(W.TS, "fDenyTSConnections", 1)
    reg(rf"{H}\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", None)
    reg(rf"{H}\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", None)
    reg(rf"{H}\SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start", None)
    reg(rf"{H}\SYSTEM\CurrentControlSet\Services\RemoteRegistry", "Start", 4)
    reg(rf"{H}\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate", None)

    defender = {"rtp": True, "age": 1, "tamper": True, "mode": "Normal",
                "av": ["Windows Defender"]}
    ps(W.PS_DEFENDER, defender)

    net_accounts = ("Force user logoff how long after time expires?:       Never\n"
                    "Minimum password age (days):                          0\n"
                    "Maximum password age (days):                          42\n"
                    "Minimum password length:                              {length}\n"
                    "Length of password history maintained:                None\n"
                    "Lockout threshold:                                    {lock}\n"
                    "Lockout duration (minutes):                           10\n"
                    "Computer role:                                        WORKSTATION\n"
                    "The command completed successfully.")
    audit = "System audit policy\nCategory/Subcategory                      Setting\nLogon/Logoff\n  Logon                                   {s}\n"

    if not hardened:
        f["manage-bde -status C:"] = (0, "Volume C: [Windows]\n    Conversion Status:    Fully Decrypted\n"
                                         "    Percentage Encrypted: 0.0%\n    Protection Status:    Protection Off\n")
        reg(rf"{H}\SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled", 0)
        ps(W.PS_DEVICEGUARD, {"running": []})
        reg(W.LSA, "RunAsPPL", None)
        reg(W.POL_SYS, "ConsentPromptBehaviorAdmin", 5)
        reg(rf"{H}\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", None)
        reg(rf"{H}\SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp", 1)
        reg(rf"{H}\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 0x91)
        reg(rf"{H}\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", None)
        reg(W.POL_SYS, "InactivityTimeoutSecs", None)
        reg(r"HKCU\Control Panel\Desktop", "ScreenSaveActive", "0", "REG_SZ")
        f["net accounts"] = (0, net_accounts.format(length=0, lock=10))
        ps(W.PS_PENDING_UPDATES, ["2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5070000)",
                                  "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602",
                                  "NVIDIA - Display - 32.0.15.8000"])
        f[f"auditpol /get /subcategory:{W.AUDIT_LOGON_GUID}"] = (0, audit.format(s="Success"))
    else:
        f["manage-bde -status C:"] = (0, "Volume C: [Windows]\n    Conversion Status:    Fully Encrypted\n"
                                         "    Percentage Encrypted: 100.0%\n    Protection Status:    Protection On\n")
        reg(rf"{H}\SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled", 1)
        ps(W.PS_DEVICEGUARD, {"running": [2]})
        reg(W.LSA, "RunAsPPL", 2)
        reg(W.POL_SYS, "ConsentPromptBehaviorAdmin", 2)
        reg(rf"{H}\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0)
        reg(rf"{H}\SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp", 0)
        reg(rf"{H}\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 0xFF)
        reg(rf"{H}\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1)
        reg(W.POL_SYS, "InactivityTimeoutSecs", 900)
        f["net accounts"] = (0, net_accounts.format(length=14, lock=5))
        ps(W.PS_PENDING_UPDATES, [])
        f[f"auditpol /get /subcategory:{W.AUDIT_LOGON_GUID}"] = (0, audit.format(s="Success and Failure"))
    return f
