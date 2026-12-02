# End Point Auditor 

**Security compliance auditing for macOS and Windows, mapped to NIST and CIS.**

[![CI](https://github.com/RobertRuizz/endpoint-compliance-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/RobertRuizz/endpoint-compliance-auditor/actions/workflows/ci.yml)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows-lightgrey)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

End Point Auditor checks how a Mac or Windows PC is configured and turns the results into the evidence a GRC team needs:

- **27 security controls per platform**, each mapped to **NIST SP 800-53 Rev. 5**, **NIST CSF 2.0** and the **CIS Benchmarks**
- A **risk-weighted compliance score** and an overall risk rating
- A **POA&M** (Plan of Action & Milestones) with remediation deadlines set by severity
- Formal **risk acceptances** that reopen automatically when they expire
- **Before/after comparisons** that prove remediation worked

It is **read-only**: it never changes a setting. It needs nothing but Python, using only the standard library and built-in OS commands.

<table>
<tr>
<td width="50%"><b>macOS</b> — my MacBook<br><img src="docs/screenshot-before.png" alt="macOS compliance report from the author's MacBook"></td>
<td width="50%"><b>Windows</b> — my gaming PC<br><img src="docs/screenshot-windows.png" alt="Windows compliance report from the author's gaming PC"></td>
</tr>
</table>

## Results on my own machines

These are real scans, not sample data.

| Machine | Score | Open findings | What happened |
|---|---|---|---|
| MacBook (macOS 26) | **79.2% → 84.9%** | 1 High · 1 Medium · 3 Low | Turned on firewall stealth mode and immediate screen lock. The rescan also caught a **regression**: *Wake for network access* had been switched back on between scans. The remaining High finding is pending macOS updates. |
| Gaming PC (Windows 11 Pro) | **70.2%** | 0 High · 7 Medium · 1 Low | No High-severity gaps. Running as an administrator is formally **risk-accepted** with a documented justification and an expiry date. |

![Before and after on my MacBook](docs/screenshot-after.png)

## Why I built this

Compliance frameworks describe *what* a secure endpoint looks like, but not how to prove it. During my information security internship at the Federal Home Loan Bank of New York, much of my work was making risk decisions about software and legacy systems. That showed me the hard part of GRC is connecting a control statement like *"SC-28: Protection of Information at Rest"* to a verifiable fact like *"FileVault is On"* or *"BitLocker protection is on."* This tool automates that connection, and it uses one control model, one scoring method and one report format for both operating systems, so results can be compared across a mixed fleet.

## Quick start

**macOS** (Terminal):

```bash
git clone https://github.com/RobertRuizz/endpoint-compliance-auditor.git
cd endpoint-compliance-auditor
sudo python3 -m endpointaudit
open reports/*.html
```

**Windows** (PowerShell, opened with *Run as administrator*):

```powershell
git clone https://github.com/RobertRuizz/endpoint-compliance-auditor.git
cd endpoint-compliance-auditor
python -m endpointaudit
```

No git? Use **Code → Download ZIP** on this page. No Python on Windows? Install it from [python.org](https://www.python.org/downloads/) and tick *Add python.exe to PATH*.

The OS is detected automatically. Without `sudo` or Administrator, everything still runs except the few checks that need elevation, which are reported as `SKIPPED`.

**Try it without scanning anything** (any OS, built-in sample data):

```bash
python3 -m endpointaudit --demo before               # macOS sample
python3 -m endpointaudit --demo before --os windows  # Windows sample
```

### Common options

| Option | What it does |
|---|---|
| `--exceptions FILE` | Apply approved risk acceptances (see below) |
| `--baseline FILE` | Compare against an earlier JSON report |
| `--fast` | Skip the slow online search for pending updates |
| `--list [--os windows]` | Print every check with its framework mappings |
| `--fail-on high` | Exit with code 1 if any High finding is open (for pipelines) |
| `-o DIR` | Write reports somewhere other than `reports/` |

To install it as a command instead, run `pip install .` and then use `endpointaudit` directly.

## What it checks

### macOS

| Domain | Examples | 800-53 |
|---|---|---|
| Data Protection | FileVault full-disk encryption | SC-28 |
| Platform Integrity | System Integrity Protection, Gatekeeper | SI-7, CM-14 |
| Network Protection | Application firewall, stealth mode | SC-7 |
| Patch Management | Automatic updates, security responses, pending patches | SI-2 |
| Remote Access | SSH, Screen Sharing, Apple Remote Desktop, Remote Apple Events | AC-17 |
| Sharing Services | SMB, AirPlay Receiver, Internet, Printer and Bluetooth Sharing | CM-7 |
| Identity & Access | Guest account, auto-login, password hints, admin rights | AC-2, AC-6, IA-2 |
| Session Security | Screen saver timeout, immediate lock, time sync | AC-11, AU-8 |

### Windows 10 / 11

| Domain | Examples | 800-53 |
|---|---|---|
| Data Protection | BitLocker on the system drive | SC-28 |
| Platform Integrity | Secure Boot, Memory integrity (HVCI) | SI-7, SC-39 |
| Credential Protection | LSA protection, WDigest plaintext passwords | SC-39, IA-5 |
| Malware Defense | Real-time antivirus, signature age, Tamper Protection, AutoRun | SI-3 |
| Network Protection | Firewall on all profiles, SMBv1 (EternalBlue), LLMNR (Responder) | SC-7, CM-7 |
| Remote Access | RDP and Network Level Authentication, Remote Assistance, Remote Registry | AC-17 |
| Identity & Access | UAC, admin rights, built-in Guest/Administrator, password length, lockout | AC-6, AC-7, IA-5 |
| Patching & Logging | Windows Update, pending updates, PowerShell script block logging, logon auditing | SI-2, AU-2, AU-12 |

How the checks gather evidence:

- **macOS:** network-service checks look at sockets that are actually listening (`netstat`) instead of trusting preference files, so they report real exposure. A new major macOS release is noted but not counted as a missing patch, because deferring major upgrades is a normal, deliberate decision.
- **Windows:** most checks read the registry with `reg.exe` and don't need Administrator. PowerShell is called with plain, readable `-Command` scripts rather than `-EncodedCommand`, because encoded PowerShell is a classic malware technique that EDR tools flag, and a security tool should be transparent about what it runs.
- **Both:** if something can't be determined reliably (a setting left at an OS default, or a third-party antivirus replacing Defender), the check reports `MANUAL` and says what to verify, instead of guessing.

## Outputs

Every scan writes three files to `reports/`:

| File | Audience | Contents |
|---|---|---|
| `*.html` | Management, auditors | Score, risk rating, NIST CSF 2.0 coverage, filterable findings with evidence and remediation steps |
| `*.json` | Tooling, SIEM, dashboards | Full machine-readable results; also serves as a baseline for later scans |
| `*-poam.csv` | Remediation owners | One row per open finding, due in 30 days (High), 90 (Medium) or 180 (Low) |

## GRC features

**Risk-weighted scoring.** A failed High control costs three times as much as a failed Low one, so the score reflects risk rather than a raw count. The report shows the raw pass rate as well, for transparency.

**Risk acceptance.** Not every finding should be fixed. An exception records the justification, who approved it and when it **expires**. Until then the finding shows as `RISK ACCEPTED`; after that it reopens on its own.

```bash
python3 -m endpointaudit --exceptions examples/exceptions-mac.json        # macOS
python -m endpointaudit --exceptions examples/exceptions-windows.json     # Windows
```

```json
{
  "WIN-018": {
    "justification": "Single-user home PC; the owner is also the administrator. Compensating controls: UAC on, Defender real-time and Tamper Protection on.",
    "approved_by": "System owner",
    "expires": "2027-06-30"
  }
}
```

**Before/after evidence.** Save a baseline, remediate, then rescan:

```bash
python3 -m endpointaudit -o reports/before
# ...apply fixes...
python3 -m endpointaudit -o reports/after --baseline reports/before/endpointaudit-*.json
```

Sample reports from demo mode:
- **macOS:** [before](docs/sample-report-before.html) · [after](docs/sample-report-after.html) · [POA&M](docs/sample-poam.csv)
- **Windows:** [before](docs/sample-windows-before.html) · [after](docs/sample-windows-after.html) · [POA&M](docs/sample-windows-poam.csv)

## Design

```
endpointaudit/
  runner.py   Runs OS commands: no shell, no stdin, timeouts, cached. Swappable for a fixture runner.
  core.py     Check and Status definitions shared by every platform.
  checks.py   macOS control catalog: test function + severity + framework mappings per check.
  windows.py  Windows control catalog (registry, PowerShell, built-in tools).
  engine.py   Runs checks, applies exceptions, scores, compares baselines.
  report.py   Terminal, HTML, JSON and POA&M writers.
  demo.py     Realistic captured macOS and Windows output for demo mode and tests.
tests/        38 unit tests that run on any OS
```

- **Platform-independent core.** Scoring, exceptions, comparisons and reports know nothing about the OS. Adding Windows meant writing a new check catalog; nothing else changed.
- **Testable anywhere.** Checks reach the system only through the runner, so the test suite replays captured macOS and Windows output on Linux.
- **Fail-safe.** If one check crashes, it is recorded as `ERROR` and the rest of the scan continues.
- **No injection surface.** Commands are argument lists, never shell strings, and all evidence is HTML-escaped in reports.
- **CI.** GitHub Actions runs the tests on Linux, then live scans on real macOS and Windows runners and publishes their reports as build artifacts.

## Limitations and roadmap

- Windows checks parse English-language output from `manage-bde`, `net accounts` and `auditpol`; other display languages may report `MANUAL`.
- CIS references are given at the benchmark **section** level, because recommendation numbers change between benchmark versions.
- This tool assesses one machine at a time. In an enterprise, the same controls are enforced centrally with MDM profiles on Macs (see NIST's [macOS Security Compliance Project](https://github.com/usnistgov/macos_security)) and Group Policy or Intune on Windows.
- Planned: Linux support and an OSCAL assessment-results export.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
