# macaudit — macOS Security Compliance Auditor

[![CI](https://github.com/YOUR-USERNAME/mac-compliance-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR-USERNAME/mac-compliance-auditor/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

A command-line tool that audits a Mac's security configuration and turns the results into the evidence a GRC team needs. It produces a risk-weighted compliance score, findings mapped to **NIST SP 800-53 Rev. 5**, **NIST CSF 2.0** and the **CIS macOS Benchmark**, a **POA&M** for remediation tracking, formal **risk acceptances**, and **before/after comparisons**.

It covers both halves of security compliance: the technical work of checking the system, and the governance work of explaining what the results mean for risk.

![Sample report](docs/screenshot-before.png)

## Why I built this

Compliance frameworks tell you *what* a secure endpoint looks like, but not how to prove it. During my internship at the Federal Home Loan Bank of New York I spent much of my time on risk decisions about software and legacy systems. That work showed me that the hard part of GRC is connecting a control statement like *"SC-28: Protection of Information at Rest"* to a concrete, verifiable fact like *"FileVault is On."* This tool automates that connection for macOS.

## Quick start

```bash
git clone https://github.com/YOUR-USERNAME/mac-compliance-auditor.git
cd mac-compliance-auditor
python3 -m macaudit              # scan this Mac (read-only)
sudo python3 -m macaudit         # also evaluates checks that need root
```

No installation and no third-party packages are needed; it uses only the Python standard library and built-in macOS commands. Reports are written to `reports/`.

**Not on a Mac?** Run it against built-in sample data on any OS:

```bash
python3 -m macaudit --demo before
```

## What it checks

27 controls across 8 domains. Run `python3 -m macaudit --list` to see every check and its mappings.

| Domain | Examples | 800-53 |
|---|---|---|
| Data Protection | FileVault full-disk encryption | SC-28 |
| Platform Integrity | System Integrity Protection, Gatekeeper | SI-7, CM-14 |
| Network Protection | Application firewall, stealth mode | SC-7 |
| Patch Management | Automatic updates, security responses, pending updates | SI-2 |
| Remote Access | SSH, Screen Sharing, Apple Remote Desktop, Remote Apple Events | AC-17 |
| Sharing Services | SMB, AirPlay Receiver, Internet/Printer/Bluetooth Sharing | CM-7 |
| Identity & Access | Guest account, auto-login, password hints, admin rights | AC-2, AC-6, IA-2 |
| Session Security | Screen saver timeout, immediate lock | AC-11 |

Every check is **read-only**. macaudit never changes a setting. Network-service checks inspect actual listening sockets (`netstat`) rather than trusting preference files, so they report what is really exposed.

## Outputs

| File | Audience | Contents |
|---|---|---|
| `*.html` | Management, auditors | Score, risk rating, CSF 2.0 coverage, filterable findings with evidence and remediation |
| `*.json` | Tooling, SIEM, dashboards | Full machine-readable results; also used as a baseline for later scans |
| `*-poam.csv` | Remediation owners | Plan of Action & Milestones with due dates by severity (High 30 days, Medium 90, Low 180) |

## GRC features

**Risk-weighted scoring.** A failed High control costs three times as much as a failed Low one, so the score reflects risk, not just a count of checks. The report also shows the raw pass rate for transparency.

**Risk acceptance.** Not every finding should be fixed. Exceptions are documented in a JSON file with a justification, an approver and an **expiry date**. Once an exception expires, the finding automatically reopens.

```bash
python3 -m macaudit --exceptions examples/exceptions.json
```

```json
{
  "MAC-024": {
    "justification": "Single-user personal Mac; owner is the administrator. Compensating controls: ...",
    "approved_by": "System owner",
    "expires": "2027-06-30"
  }
}
```

**Before/after evidence.** Save a baseline, remediate, then rescan to show measurable improvement:

```bash
python3 -m macaudit -o reports/before
# ...harden the Mac...
python3 -m macaudit -o reports/after --baseline reports/before/macaudit-*.json
```

![Before and after](docs/screenshot-after.png)

**CI gating.** `--fail-on high` exits non-zero if any High-severity finding is open, so the tool can act as a compliance gate in a pipeline. The included GitHub Actions workflow runs the test suite on Linux and a live scan on a macOS runner.

## Sample results

Sample reports from demo mode are in [`docs/`](docs/): [before hardening](docs/sample-report-before.html), [after hardening](docs/sample-report-after.html), and the [POA&M](docs/sample-poam.csv).

## Design

```
macaudit/
  runner.py   Executes commands (no shell, cached, timeouts). Swappable for a fixture runner.
  checks.py   The control catalog: each check = test function + severity + framework mappings.
  engine.py   Runs checks, applies exceptions, scores, compares baselines.
  report.py   Terminal, HTML, JSON and POA&M writers.
  demo.py     Realistic sample macOS output for demo mode and tests.
tests/        Unit tests (run on any OS)
```

Some design decisions:
- **Testable on any OS.** Checks talk to the system only through a runner, so tests feed in captured macOS output and run on Linux CI.
- **Honest statuses.** If a setting can't be determined (for example, an update preference left at the macOS default), the check reports `MANUAL` instead of guessing. Root-only checks report `SKIPPED` rather than failing.
- **Fail-safe.** If one check crashes, it is recorded as `ERROR` and the rest of the scan continues.
- **No injection surface.** Commands are passed as argument lists and never through a shell, and all evidence is HTML-escaped in reports.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations and roadmap

- CIS references are given at the benchmark **section** level. Recommendation numbers change between benchmark versions, so confirm them against the version you are assessing.
- This tool assesses a single Mac. In an enterprise, the same controls are enforced through MDM configuration profiles. The NIST [macOS Security Compliance Project (mSCP)](https://github.com/usnistgov/macos_security) is the reference for that approach.
- Planned: password policy checks (`pwpolicy`), configuration-profile awareness, an optional remediation script with a confirmation prompt, and an OSCAL assessment-results export.

## License

MIT
