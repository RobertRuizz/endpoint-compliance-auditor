"""Security control checks for Windows 10 and 11.

Same model as the macOS catalog: each Check pairs a read-only test with
severity, rationale, remediation and mappings to NIST SP 800-53 Rev. 5,
NIST CSF 2.0 and the CIS Microsoft Windows Benchmark section.

Design notes
- Registry values are read with reg.exe (/reg:64 so 32-bit Python still sees
  the 64-bit registry). Most checks therefore work without Administrator.
- PowerShell is invoked with plain, readable -Command scripts. -EncodedCommand
  would avoid quoting issues, but encoded PowerShell is a classic malware
  pattern that EDR tools flag, and a security tool should be transparent.
- Scripts use only single quotes so Windows argument quoting can't mangle them.
- Every test is read-only. The tool never changes a setting.
"""
from __future__ import annotations

import json
import re
from typing import Any, List, Optional

from .core import Check, Status

PS = ["powershell", "-NoProfile", "-NonInteractive", "-Command"]

# --------------------------------------------------------------------------
# PowerShell scripts (constants so tests and demo data can reference them)
# --------------------------------------------------------------------------

PS_HOST = ("$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; "
           "[pscustomobject]@{host=$env:COMPUTERNAME; os=$os.Caption; version=$os.Version; "
           "model=$cs.Model; arch=$env:PROCESSOR_ARCHITECTURE; user=$env:USERNAME} | ConvertTo-Json -Compress")

PS_DEFENDER = ("$o=@{}; try { $s=Get-MpComputerStatus -ErrorAction Stop; "
               "$o.rtp=$s.RealTimeProtectionEnabled; $o.age=$s.AntivirusSignatureAge; "
               "$o.tamper=$s.IsTamperProtected; $o.mode=[string]$s.AMRunningMode } "
               "catch { $o.error=$_.Exception.Message }; "
               "try { $o.av=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
               "-ErrorAction Stop | ForEach-Object { $_.displayName }) } catch { $o.av=@() }; "
               "$o | ConvertTo-Json -Compress")

PS_FIREWALL = ("Get-NetFirewallProfile | Select-Object Name, "
               "@{n='Enabled';e={$_.Enabled.ToString()}} | ConvertTo-Json -Compress")

PS_ACCOUNTS = ("Get-LocalUser | Where-Object { $_.SID.Value -match '-50[01]$' } | "
               "Select-Object Name, Enabled, @{n='Sid';e={$_.SID.Value}} | ConvertTo-Json -Compress")

PS_DEVICEGUARD = ("Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard | "
                  "Select-Object @{n='running';e={@($_.SecurityServicesRunning)}} | ConvertTo-Json -Compress")

PS_PENDING_UPDATES = ("$r=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()"
                      ".Search('IsInstalled=0 and IsHidden=0 and Type=''Software'''); "
                      "ConvertTo-Json -Compress -InputObject @($r.Updates | ForEach-Object { $_.Title })")

AUDIT_LOGON_GUID = "{0CCE9215-69AE-11D9-BED3-505054503030}"  # "Logon" subcategory, language-independent

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def reg_cmd(key: str, name: str) -> List[str]:
    return ["reg", "query", key, "/v", name, "/reg:64"]


def _reg(runner, key: str, name: str) -> Optional[str]:
    """Read one registry value. DWORDs come back as decimal strings; None if absent."""
    res = runner.run(reg_cmd(key, name))
    if not res.ok:
        return None
    for line in res.output.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].lower() == name.lower() and parts[1].startswith("REG_"):
            value = parts[2].strip()
            if parts[1] in ("REG_DWORD", "REG_QWORD"):
                return str(int(value, 16))
            return value
    return None


def _reg_int(runner, key: str, name: str) -> Optional[int]:
    v = _reg(runner, key, name)
    return int(v) if v is not None and v.lstrip("-").isdigit() else None


def _ps_json(runner, script: str, timeout: int = 60) -> Any:
    """Run a PowerShell script that emits JSON. Returns None on any failure."""
    res = runner.run(PS + [script], timeout=timeout)
    if not res.ok:
        return None
    out = res.output.strip()
    if not out:
        return []
    try:
        return json.loads(out)
    except ValueError:
        return None


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


HKLM = "HKLM"
POL_SYS = rf"{HKLM}\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
TS = rf"{HKLM}\SYSTEM\CurrentControlSet\Control\Terminal Server"
LSA = rf"{HKLM}\SYSTEM\CurrentControlSet\Control\Lsa"

# --------------------------------------------------------------------------
# tests
# --------------------------------------------------------------------------


def t_bitlocker(r):
    res = r.run(["manage-bde", "-status", "C:"])
    if res.returncode == 127 or "not recognized" in res.output:
        return Status.MANUAL, ("manage-bde is not available (likely Windows Home). Check Settings > "
                               "Privacy & security > Device encryption")
    if re.search(r"Protection Status:\s*Protection On", res.output):
        return Status.PASS, "C: Protection On"
    if re.search(r"Protection Status:\s*Protection Off", res.output):
        conv = re.search(r"Conversion Status:\s*(.+)", res.output)
        detail = f" (conversion: {conv.group(1).strip()})" if conv else ""
        return Status.FAIL, f"C: Protection Off{detail}"
    return Status.ERROR, res.output[:300] or "no output from manage-bde"


def _defender(r) -> Optional[dict]:
    d = _ps_json(r, PS_DEFENDER)
    return d if isinstance(d, dict) else None


def _third_party_av(d: dict) -> List[str]:
    return [n for n in _as_list(d.get("av")) if n and "defender" not in n.lower()]


def t_defender_rtp(r):
    d = _defender(r)
    if d is None:
        return Status.ERROR, "Could not query Microsoft Defender or Security Center"
    if d.get("rtp") is True:
        return Status.PASS, "Microsoft Defender real-time protection is on"
    others = _third_party_av(d)
    if others:
        return Status.MANUAL, (f"Defender is not the active antivirus; registered product(s): {', '.join(others)}. "
                               "Verify that product's real-time protection is on")
    return Status.FAIL, "No real-time antivirus protection detected"


def t_defender_sigs(r):
    d = _defender(r)
    if d is None or "age" not in d:
        return Status.MANUAL, "Defender status unavailable; verify your antivirus definitions are current"
    if d.get("rtp") is not True and _third_party_av(d):
        return Status.MANUAL, "Third-party antivirus in use; verify its definitions are current"
    age = d.get("age")
    if isinstance(age, int) and age <= 7:
        return Status.PASS, f"Antivirus signatures are {age} day(s) old"
    return Status.FAIL, f"Antivirus signatures are {age} day(s) old (limit is 7)"


def t_tamper(r):
    d = _defender(r)
    if d is None or "tamper" not in d:
        return Status.MANUAL, "Defender status unavailable"
    if d.get("rtp") is not True and _third_party_av(d):
        return Status.MANUAL, "Third-party antivirus in use; verify its self-protection setting"
    return (Status.PASS, "Tamper Protection is on") if d.get("tamper") else (Status.FAIL, "Tamper Protection is off")


def t_firewall(r):
    profiles = _as_list(_ps_json(r, PS_FIREWALL))
    if not profiles:
        return Status.ERROR, "Could not read firewall profiles"
    off = [p.get("Name") for p in profiles if str(p.get("Enabled")).lower() != "true"]
    if off:
        return Status.FAIL, f"Firewall is off for: {', '.join(off)}"
    return Status.PASS, "Firewall is on for " + ", ".join(p.get("Name") for p in profiles)


def t_uac(r):
    v = _reg_int(r, POL_SYS, "EnableLUA")
    if v == 0:
        return Status.FAIL, "EnableLUA = 0 (UAC is off; every admin process runs fully elevated)"
    return Status.PASS, "UAC is on" + (" (EnableLUA = 1)" if v == 1 else "")


def t_uac_prompt(r):
    v = _reg_int(r, POL_SYS, "ConsentPromptBehaviorAdmin")
    if v == 0:
        return Status.FAIL, "ConsentPromptBehaviorAdmin = 0 (admins elevate silently, no prompt)"
    if v in (1, 2):
        return Status.PASS, f"ConsentPromptBehaviorAdmin = {v} (prompt on the secure desktop)"
    return Status.FAIL, (f"ConsentPromptBehaviorAdmin = {5 if v is None else v} (Windows default: Microsoft-signed "
                         "binaries elevate without a prompt). CIS recommends 2")


def t_rdp(r):
    deny = _reg_int(r, TS, "fDenyTSConnections")
    if deny == 1 or deny is None:
        return Status.PASS, "Remote Desktop is disabled"
    nla = _reg_int(r, TS + r"\WinStations\RDP-Tcp", "UserAuthentication")
    if nla == 1:
        return Status.FAIL, "Remote Desktop is enabled (Network Level Authentication required)"
    return Status.FAIL, "Remote Desktop is enabled WITHOUT Network Level Authentication"


def t_smb1(r):
    server = _reg_int(r, rf"{HKLM}\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    client = _reg_int(r, rf"{HKLM}\SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start")
    problems = []
    if server == 1:
        problems.append("SMBv1 server enabled (SMB1 = 1)")
    if client is not None and client != 4:
        problems.append(f"SMBv1 client driver installed (mrxsmb10 Start = {client})")
    if problems:
        return Status.FAIL, "; ".join(problems)
    return Status.PASS, "SMBv1 server and client are not enabled"


def t_llmnr(r):
    v = _reg_int(r, rf"{HKLM}\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast")
    if v == 0:
        return Status.PASS, "LLMNR disabled by policy (EnableMulticast = 0)"
    return Status.FAIL, "LLMNR is enabled (Windows default); name lookups can be spoofed on the local network"


def t_wdigest(r):
    v = _reg_int(r, rf"{HKLM}\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
    if v == 1:
        return Status.FAIL, "UseLogonCredential = 1 (plaintext passwords kept in LSASS memory)"
    return Status.PASS, "WDigest does not store plaintext credentials"


def t_lsa_ppl(r):
    v = _reg_int(r, LSA, "RunAsPPL")
    if v in (1, 2):
        return Status.PASS, f"RunAsPPL = {v} (LSASS runs as a protected process)"
    if v == 0:
        return Status.FAIL, "RunAsPPL = 0 (LSA protection explicitly disabled)"
    return Status.MANUAL, ("RunAsPPL not set; Windows 11 may enable it by default. Verify in Windows Security > "
                           "Device security > Core isolation > Local Security Authority protection")


def t_secure_boot(r):
    v = _reg_int(r, rf"{HKLM}\SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    if v == 1:
        return Status.PASS, "UEFI Secure Boot is on"
    if v == 0:
        return Status.FAIL, "UEFI Secure Boot is off"
    return Status.FAIL, "Secure Boot state not found (legacy BIOS boot or unsupported firmware)"


def t_hvci(r):
    d = _ps_json(r, PS_DEVICEGUARD)
    if not isinstance(d, dict):
        return Status.MANUAL, "Could not query Device Guard; check Windows Security > Device security > Core isolation"
    running = [int(x) for x in _as_list(d.get("running")) if str(x).isdigit()]
    if 2 in running:
        return Status.PASS, "Memory integrity (HVCI) is running"
    return Status.FAIL, "Memory integrity (HVCI) is not running"


def _builtin_accounts(r):
    return {str(a.get("Sid", ""))[-3:]: a for a in _as_list(_ps_json(r, PS_ACCOUNTS)) if isinstance(a, dict)}


def t_guest(r):
    acct = _builtin_accounts(r).get("501")
    if acct is None:
        return Status.MANUAL, "Could not read the built-in Guest account"
    if acct.get("Enabled"):
        return Status.FAIL, f"Built-in Guest account '{acct.get('Name')}' is enabled"
    return Status.PASS, "Built-in Guest account is disabled"


def t_builtin_admin(r):
    acct = _builtin_accounts(r).get("500")
    if acct is None:
        return Status.MANUAL, "Could not read the built-in Administrator account"
    if acct.get("Enabled"):
        return Status.FAIL, f"Built-in Administrator account '{acct.get('Name')}' is enabled"
    return Status.PASS, "Built-in Administrator account is disabled"


def t_daily_admin(r):
    res = r.run(["whoami", "/groups"])
    if not res.ok:
        return Status.ERROR, res.output[:200]
    # S-1-5-32-544 = BUILTIN\Administrators. Present (even as "deny only" under UAC) means the user is an admin.
    if "S-1-5-32-544" in res.output:
        return Status.FAIL, "The account running this scan is a member of BUILTIN\\Administrators"
    return Status.PASS, "The account running this scan is a standard user"


def _net_accounts(r) -> Optional[dict]:
    res = r.run(["net", "accounts"])
    if not res.ok:
        return None
    out = {}
    for line in res.output.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            out[k.strip().lower()] = v.strip()
    return out


def t_pw_length(r):
    a = _net_accounts(r)
    v = a.get("minimum password length") if a else None
    if v is None or not v.isdigit():
        return Status.MANUAL, "Could not read local password policy (net accounts)"
    n = int(v)
    if n >= 14:
        return Status.PASS, f"Minimum password length is {n}"
    return Status.FAIL, f"Minimum password length is {n} (CIS recommends 14). Applies to local accounts"


def t_lockout(r):
    a = _net_accounts(r)
    v = a.get("lockout threshold") if a else None
    if v is None:
        return Status.MANUAL, "Could not read account lockout policy (net accounts)"
    if v.isdigit() and 1 <= int(v) <= 5:
        return Status.PASS, f"Accounts lock after {v} failed attempts"
    return Status.FAIL, f"Lockout threshold is {v} (CIS recommends 5 or fewer, not 0/Never)"


def t_screen_lock(r):
    machine = _reg_int(r, POL_SYS, "InactivityTimeoutSecs")
    if machine and machine <= 900:
        return Status.PASS, f"Machine inactivity limit is {machine // 60} min"
    desk = r"HKCU\Control Panel\Desktop"
    active = _reg(r, desk, "ScreenSaveActive")
    secure = _reg(r, desk, "ScreenSaverIsSecure")
    timeout = _reg(r, desk, "ScreenSaveTimeOut")
    if active == "1" and secure == "1" and timeout and timeout.isdigit() and 0 < int(timeout) <= 900:
        return Status.PASS, f"Password-protected screen saver starts after {int(timeout) // 60} min"
    return Status.FAIL, "No machine inactivity limit or password-protected screen saver of 15 minutes or less"


def t_autorun(r):
    v = _reg_int(r, rf"{HKLM}\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun")
    if v == 255:
        return Status.PASS, "AutoRun disabled for all drives (NoDriveTypeAutoRun = 0xFF)"
    return Status.FAIL, f"AutoRun not disabled for all drives (NoDriveTypeAutoRun = {'not set' if v is None else hex(v)})"


def t_ps_logging(r):
    v = _reg_int(r, rf"{HKLM}\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                 "EnableScriptBlockLogging")
    if v == 1:
        return Status.PASS, "PowerShell script block logging is on"
    return Status.FAIL, "PowerShell script block logging is off"


def t_remote_registry(r):
    v = _reg_int(r, rf"{HKLM}\SYSTEM\CurrentControlSet\Services\RemoteRegistry", "Start")
    if v is None or v == 4:
        return Status.PASS, "Remote Registry service is disabled" + (" (not installed)" if v is None else "")
    names = {2: "Automatic", 3: "Manual"}
    return Status.FAIL, f"Remote Registry service start type is {names.get(v, v)}"


def t_remote_assistance(r):
    v = _reg_int(r, rf"{HKLM}\SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp")
    if v == 1:
        return Status.FAIL, "Remote Assistance connections are allowed"
    return Status.PASS, "Remote Assistance is off"


def t_auto_update(r):
    v = _reg_int(r, rf"{HKLM}\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate")
    if v == 1:
        return Status.FAIL, "Automatic updates are disabled by policy (NoAutoUpdate = 1)"
    return Status.PASS, "Automatic updates are not disabled"


def t_pending_updates(r):
    titles = _ps_json(r, PS_PENDING_UPDATES, timeout=180)
    if titles is None:
        return Status.ERROR, "Windows Update search failed"
    # Defender definition updates install on their own several times a day; they are not patch gaps.
    patches = [t for t in _as_list(titles) if "security intelligence update" not in str(t).lower()]
    if not patches:
        return Status.PASS, "No pending Windows updates"
    return Status.FAIL, f"{len(patches)} pending update(s): " + "; ".join(patches)


def t_audit_logon(r):
    res = r.run(["auditpol", "/get", f"/subcategory:{AUDIT_LOGON_GUID}"])
    if not res.ok:
        return Status.ERROR, res.output[:200] or "auditpol failed"
    if "Success and Failure" in res.output:
        return Status.PASS, "Logon events: Success and Failure"
    for setting in ("No Auditing", "Success", "Failure"):
        if re.search(rf"\s{setting}\s*$", res.output, re.M):
            return Status.FAIL, f"Logon events: {setting} (CIS requires Success and Failure)"
    return Status.MANUAL, "Could not parse audit policy output"


# --------------------------------------------------------------------------
# catalog
# --------------------------------------------------------------------------

ACCT = "1 - Account Policies"
LOCAL = "2 - Local Policies"
SVC = "5 - System Services"
FW = "9 - Windows Defender Firewall with Advanced Security"
AUDIT = "17 - Advanced Audit Policy Configuration"
ADMX = "18 - Administrative Templates (Computer)"

WINDOWS_CHECKS: List[Check] = [
    # --- Data protection & platform integrity ---------------------------
    Check("WIN-001", "BitLocker protects the system drive", "Data Protection", "High",
          "Without disk encryption, anyone with physical access can pull the drive and read every file, "
          "including saved browser passwords and game-launcher tokens.",
          "Settings > Privacy & security > Device encryption (Home) or Control Panel > BitLocker Drive "
          "Encryption > Turn on (Pro). Save the recovery key to your Microsoft account or print it.",
          ("SC-28", "SC-28(1)"), ("PR.DS-01",), ADMX, t_bitlocker, requires_root=True),
    Check("WIN-002", "UEFI Secure Boot is enabled", "Platform Integrity", "High",
          "Secure Boot blocks bootkits and unsigned bootloaders that load before Windows and its antivirus.",
          "Enable Secure Boot in the UEFI/BIOS setup (disk must use GPT; CSM/legacy boot off).",
          ("SI-7", "SI-7(9)"), ("PR.PS-01",), ADMX, t_secure_boot),
    Check("WIN-003", "Memory integrity (HVCI) is running", "Platform Integrity", "Medium",
          "Hypervisor-protected code integrity stops malicious or vulnerable kernel drivers from loading, "
          "a technique ransomware gangs use to kill security tools.",
          "Windows Security > Device security > Core isolation > Memory integrity > On, then restart. "
          "Incompatible drivers will be listed; update or remove them.",
          ("SI-7", "SC-39"), ("PR.PS-01",), ADMX, t_hvci),
    Check("WIN-004", "LSA protection is enabled", "Credential Protection", "Medium",
          "Running LSASS as a protected process blocks credential-dumping tools such as Mimikatz from "
          "reading password hashes out of memory.",
          "Windows Security > Device security > Core isolation > Local Security Authority protection > On.",
          ("SC-39", "IA-5"), ("PR.AA-01",), ADMX, t_lsa_ppl),
    Check("WIN-005", "WDigest does not store plaintext passwords", "Credential Protection", "High",
          "With UseLogonCredential = 1, Windows keeps cleartext passwords in memory, where any attacker with "
          "admin rights can read them.",
          r"Delete or set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential = 0.",
          ("IA-5", "SC-28"), ("PR.AA-01",), ADMX, t_wdigest),

    # --- Malware defense ------------------------------------------------
    Check("WIN-006", "Real-time antivirus protection is on", "Malware Defense", "High",
          "Real-time scanning is the last line of defense against malicious downloads, cracked game mods and "
          "infected attachments.",
          "Windows Security > Virus & threat protection > Manage settings > Real-time protection > On.",
          ("SI-3",), ("DE.CM-09", "PR.PS-05"), ADMX, t_defender_rtp),
    Check("WIN-007", "Antivirus signatures are current (7 days or less)", "Malware Defense", "Medium",
          "Stale definitions miss recent malware families.",
          "Windows Security > Virus & threat protection > Protection updates > Check for updates.",
          ("SI-3",), ("DE.CM-09",), ADMX, t_defender_sigs),
    Check("WIN-008", "Defender Tamper Protection is on", "Malware Defense", "Medium",
          "Tamper Protection stops malware (and scripts) from switching Defender off before acting.",
          "Windows Security > Virus & threat protection > Manage settings > Tamper Protection > On.",
          ("SI-3", "SI-7"), ("PR.PS-05",), ADMX, t_tamper),
    Check("WIN-009", "AutoRun is disabled for all drives", "Malware Defense", "Medium",
          "AutoRun lets removable media launch code automatically, a classic USB malware vector.",
          "Group Policy: Computer Configuration > Administrative Templates > Windows Components > "
          "AutoPlay Policies > Turn off AutoPlay = Enabled, All drives.",
          ("CM-7", "SI-3"), ("PR.PS-05",), ADMX, t_autorun),

    # --- Network protection ---------------------------------------------
    Check("WIN-010", "Firewall is on for all profiles", "Network Protection", "High",
          "A profile with the firewall off (often Public) leaves every listening service exposed on that network.",
          "Windows Security > Firewall & network protection: turn on Domain, Private and Public.",
          ("SC-7",), ("PR.IR-01",), FW, t_firewall),
    Check("WIN-011", "SMBv1 is disabled", "Network Protection", "High",
          "SMBv1 is the protocol WannaCry and NotPetya exploited (EternalBlue). Nothing modern needs it.",
          "Turn Windows features on or off > uncheck 'SMB 1.0/CIFS File Sharing Support', or run "
          "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol.",
          ("CM-7",), ("PR.PS-01", "PR.IR-01"), ADMX, t_smb1),
    Check("WIN-012", "LLMNR is disabled", "Network Protection", "Medium",
          "LLMNR answers name lookups from anyone on the local network; tools like Responder abuse it to "
          "capture password hashes.",
          "Group Policy: Computer Configuration > Administrative Templates > Network > DNS Client > "
          "Turn off multicast name resolution = Enabled.",
          ("CM-7", "SC-20"), ("PR.IR-01",), ADMX, t_llmnr),

    # --- Remote access --------------------------------------------------
    Check("WIN-013", "Remote Desktop is disabled", "Remote Access", "High",
          "Exposed RDP is one of the most common ransomware entry points; it is constantly brute-forced.",
          "Settings > System > Remote Desktop > Off. If needed, require Network Level Authentication and use a VPN.",
          ("AC-17", "IA-2"), ("PR.AA-05", "PR.IR-01"), ADMX, t_rdp),
    Check("WIN-014", "Remote Assistance is disabled", "Remote Access", "Medium",
          "Remote Assistance invitations are a favorite tool of tech-support scammers.",
          "System Properties > Remote > uncheck 'Allow Remote Assistance connections to this computer'.",
          ("AC-17",), ("PR.AA-05",), ADMX, t_remote_assistance),
    Check("WIN-015", "Remote Registry service is disabled", "Remote Access", "Low",
          "Remote Registry lets other machines read and change this computer's registry over the network.",
          "services.msc > Remote Registry > Startup type: Disabled.",
          ("CM-7", "AC-17"), ("PR.PS-01",), SVC, t_remote_registry),

    # --- Identity & access ----------------------------------------------
    Check("WIN-016", "User Account Control (UAC) is enabled", "Identity & Access", "High",
          "With UAC off, every program an admin runs has full control of the system without asking.",
          "Control Panel > User Accounts > Change User Account Control settings > not 'Never notify'.",
          ("AC-6", "AC-6(10)"), ("PR.AA-05",), LOCAL, t_uac),
    Check("WIN-017", "UAC prompts administrators on the secure desktop", "Identity & Access", "Low",
          "The Windows default lets some Microsoft-signed programs elevate silently, which malware abuses to "
          "bypass UAC.",
          "Local Security Policy > Security Options > 'UAC: Behavior of the elevation prompt for administrators' "
          "= Prompt for consent on the secure desktop.",
          ("AC-6",), ("PR.AA-05",), LOCAL, t_uac_prompt),
    Check("WIN-018", "Daily-use account is not an administrator", "Identity & Access", "Medium",
          "Working as admin means one UAC click gives malware full control. Least privilege calls for a "
          "separate admin account.",
          "Create a separate admin account, then change the daily account to Standard user in "
          "Settings > Accounts > Other users. Many home users formally accept this risk instead.",
          ("AC-6", "AC-6(2)"), ("PR.AA-05",), LOCAL, t_daily_admin),
    Check("WIN-019", "Built-in Guest account is disabled", "Identity & Access", "Medium",
          "The Guest account allows anonymous, unattributable access.",
          "Run `net user guest /active:no` as Administrator.",
          ("AC-2",), ("PR.AA-01",), LOCAL, t_guest),
    Check("WIN-020", "Built-in Administrator account is disabled", "Identity & Access", "Medium",
          "The built-in Administrator (RID 500) is a well-known target and is exempt from lockout by default.",
          "Run `net user administrator /active:no` as Administrator.",
          ("AC-2", "AC-6"), ("PR.AA-01", "PR.AA-05"), LOCAL, t_builtin_admin),
    Check("WIN-021", "Minimum password length is 14 or more", "Identity & Access", "Medium",
          "Short local passwords fall quickly to offline cracking. (Microsoft accounts use their own policy.)",
          "Local Security Policy > Account Policies > Password Policy > Minimum password length = 14.",
          ("IA-5(1)",), ("PR.AA-01",), ACCT, t_pw_length),
    Check("WIN-022", "Account lockout threshold is 5 or fewer attempts", "Identity & Access", "Medium",
          "Without a low lockout threshold, local passwords and PINs can be guessed repeatedly.",
          "Local Security Policy > Account Policies > Account Lockout Policy > Account lockout threshold = 5.",
          ("AC-7",), ("PR.AA-03",), ACCT, t_lockout),
    Check("WIN-023", "Screen locks after 15 minutes of inactivity", "Session Security", "Medium",
          "An unlocked, unattended PC gives anyone nearby full access to the user's accounts.",
          "Local Security Policy > Security Options > 'Interactive logon: Machine inactivity limit' = 900, or "
          "enable a screen saver with 'On resume, display logon screen' at 15 minutes or less.",
          ("AC-11",), ("PR.AA-03",), LOCAL, t_screen_lock),

    # --- Patch management -----------------------------------------------
    Check("WIN-024", "Automatic updates are not disabled", "Patch Management", "High",
          "Disabling Windows Update leaves known, exploited vulnerabilities unpatched.",
          "Remove the NoAutoUpdate policy and keep Settings > Windows Update active.",
          ("SI-2", "SI-2(5)"), ("PR.PS-02",), ADMX, t_auto_update),
    Check("WIN-025", "No Windows updates are pending", "Patch Management", "High",
          "Pending updates mean published vulnerabilities are still present on the system.",
          "Settings > Windows Update > Check for updates > Install all, then restart.",
          ("SI-2", "RA-5"), ("PR.PS-02", "ID.RA-01"), ADMX, t_pending_updates, slow=True),

    # --- Logging --------------------------------------------------------
    Check("WIN-026", "PowerShell script block logging is enabled", "Audit & Logging", "Medium",
          "Attackers live off the land with PowerShell; script block logs record what actually ran, "
          "even when it was obfuscated.",
          "Group Policy: Administrative Templates > Windows Components > Windows PowerShell > "
          "Turn on PowerShell Script Block Logging = Enabled.",
          ("AU-2", "AU-12"), ("PR.PS-04", "DE.CM-09"), ADMX, t_ps_logging),
    Check("WIN-027", "Logon events are audited (success and failure)", "Audit & Logging", "Medium",
          "Failed and successful logon records are how brute-force attempts and stolen-credential use are detected.",
          f"Run as Administrator: auditpol /set /subcategory:{AUDIT_LOGON_GUID} /success:enable /failure:enable",
          ("AU-2", "AU-12"), ("PR.PS-04", "DE.CM-01"), AUDIT, t_audit_logon, requires_root=True),
]
