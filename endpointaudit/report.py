"""Report writers: terminal, JSON, HTML and a POA&M CSV."""
from __future__ import annotations

import csv
import datetime as dt
import html
import json
from collections import OrderedDict
from typing import Dict, List, Optional

from .checks import Status
from .engine import Finding, ScanResult

# Remediation deadlines used for the POA&M (days from scan date).
SLA_DAYS = {"High": 30, "Medium": 90, "Low": 180}

CSF_CATEGORY_NAMES = {
    "PR.AA": "Identity Management, Authentication & Access Control",
    "PR.DS": "Data Security",
    "PR.PS": "Platform Security",
    "PR.IR": "Technology Infrastructure Resilience",
    "ID.RA": "Risk Assessment",
    "DE.CM": "Continuous Monitoring",
}

_SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2}
_STATUS_ORDER = {Status.FAIL: 0, Status.ERROR: 1, Status.MANUAL: 2,
                 Status.RISK_ACCEPTED: 3, Status.SKIPPED: 4, Status.PASS: 5}


def sorted_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (_STATUS_ORDER.get(f.status, 9), _SEV_ORDER[f.severity], f.id))


# --------------------------------------------------------------------------
# terminal
# --------------------------------------------------------------------------

def terminal(result: ScanResult, color: bool = True, comparison: Optional[dict] = None) -> str:
    c = {
        Status.PASS: "\033[32m", Status.FAIL: "\033[31m", Status.RISK_ACCEPTED: "\033[35m",
        Status.MANUAL: "\033[33m", Status.SKIPPED: "\033[90m", Status.ERROR: "\033[33m",
    } if color else {}
    reset = "\033[0m" if color else ""
    bold = "\033[1m" if color else ""

    s = result.summary
    lines = [
        f"{bold}endpointaudit {result.tool_version}{reset} - {result.host['hostname']} - {result.host['os_version']}",
        "",
    ]
    for f in sorted(result.findings, key=lambda f: f.id):
        tag = f"{c.get(f.status, '')}{f.status:<13}{reset}"
        lines.append(f"  {tag} {f.id}  [{f.severity:<6}] {f.title}")
        if f.status in (Status.FAIL, Status.ERROR, Status.MANUAL):
            lines.append(f"  {'':<13} {'':<7}  -> {f.evidence}")
    lines += [
        "",
        f"{bold}Compliance score: {s['score']}%{reset} (risk-weighted)  |  "
        f"pass rate {s['pass_rate']}% of {s['evaluated']} evaluated  |  {s['rating']}",
        "Open findings: " + ", ".join(f"{n} {sev}" for sev, n in s["open_by_severity"].items()),
    ]
    if comparison:
        lines.append(f"Since baseline: score {comparison['score_delta']:+} pts, "
                     f"{len(comparison['remediated'])} remediated, {len(comparison['regressed'])} regressed")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# JSON & POA&M
# --------------------------------------------------------------------------

def write_json(result: ScanResult, path: str, comparison: Optional[dict] = None) -> None:
    data = result.to_dict()
    if comparison:
        data["comparison"] = comparison
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_poam(result: ScanResult, path: str) -> int:
    """Plan of Action & Milestones: one row per open weakness, with a due date set by severity."""
    scanned = dt.date.fromisoformat(result.scanned_at[:10])
    rows = [f for f in sorted_findings(result.findings) if f.status in (Status.FAIL, Status.RISK_ACCEPTED)]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["POA&M ID", "Check ID", "Weakness", "Severity", "NIST 800-53", "NIST CSF 2.0",
                    "Evidence", "Remediation / Milestone", "Detected", "Scheduled Completion",
                    "Status", "Risk Acceptance"])
        for i, f in enumerate(rows, 1):
            due = scanned + dt.timedelta(days=SLA_DAYS[f.severity])
            accepted = ""
            if f.status == Status.RISK_ACCEPTED and f.exception:
                e = f.exception
                accepted = f"Accepted by {e['approved_by']} until {e['expires']}: {e['justification']}"
                due_str = e["expires"]
            else:
                due_str = due.isoformat()
            w.writerow([f"POAM-{i:03d}", f.id, f"Control not met: {f.title}", f.severity, "; ".join(f.nist_800_53), "; ".join(f.nist_csf), f.evidence,
                        f.remediation, scanned.isoformat(), due_str,
                        "Risk Accepted" if f.status == Status.RISK_ACCEPTED else "Open", accepted])
    return len(rows)


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

def _e(s: object) -> str:
    return html.escape(str(s))


def _csf_coverage(findings: List[Finding]) -> "OrderedDict[str, Dict[str, int]]":
    cov: Dict[str, Dict[str, int]] = {}
    for f in findings:
        if f.status not in Status.SCORED:
            continue
        for sub in f.nist_csf:
            cat = sub.split("-")[0]
            d = cov.setdefault(cat, {"pass": 0, "total": 0})
            d["total"] += 1
            d["pass"] += f.status == Status.PASS
    return OrderedDict(sorted(cov.items()))


def write_html(result: ScanResult, path: str, comparison: Optional[dict] = None) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(result, comparison))


def render_html(result: ScanResult, comparison: Optional[dict] = None) -> str:
    s = result.summary
    counts = s["counts"]
    score = float(s["score"])
    h = result.host
    cis_name = ("CIS Microsoft Windows Benchmark" if h.get("platform") == "windows"
                else "CIS macOS Benchmark")
    rating_cls = {"High Risk": "high", "Elevated Risk": "elev", "Moderate Risk": "mod", "Low Risk": "low"}[s["rating"]]

    # --- comparison banner
    comp_html = ""
    if comparison:
        delta = comparison["score_delta"]
        comp_html = f"""
<section class="card compare">
  <div><span class="eyebrow">Since baseline ({_e(comparison['baseline_scanned_at'][:10])})</span>
  <div class="delta {'up' if delta >= 0 else 'down'}">{comparison['baseline_score']}% &rarr; {comparison['current_score']}%
  <span>{delta:+} pts</span></div></div>
  <div class="cmp-stats">
    <div><b>{len(comparison['remediated'])}</b> remediated</div>
    <div><b>{len(comparison['regressed'])}</b> regressed</div>
    <div><b>{len(comparison['still_open'])}</b> still open</div>
  </div>
</section>"""

    # --- CSF coverage
    cov_rows = ""
    for cat, d in _csf_coverage(result.findings).items():
        pct = round(100 * d["pass"] / d["total"])
        cov_rows += f"""<tr><td class="mono">{_e(cat)}</td><td>{_e(CSF_CATEGORY_NAMES.get(cat, ''))}</td>
<td class="num">{d['pass']}/{d['total']}</td>
<td class="barcell"><div class="bar"><i style="width:{pct}%"></i></div></td><td class="num">{pct}%</td></tr>"""

    # --- findings
    rows = ""
    for f in sorted_findings(result.findings):
        st = f.status.replace(" ", "-").lower()
        exc = ""
        if f.exception:
            e = f.exception
            exc = f"""<div class="exc"><b>Risk acceptance</b> &mdash; approved by {_e(e['approved_by'])},
expires {_e(e['expires'])}.<br>{_e(e['justification'])}{('<br><b>' + _e(e['note']) + '</b>') if e.get('note') else ''}</div>"""
        rows += f"""
<details class="finding s-{st}">
  <summary>
    <span class="pill p-{st}">{_e(f.status)}</span>
    <span class="fid mono">{_e(f.id)}</span>
    <span class="ftitle">{_e(f.title)}</span>
    <span class="sev sev-{f.severity.lower()}">{_e(f.severity)}</span>
  </summary>
  <div class="fbody">
    <dl>
      <dt>Evidence</dt><dd class="mono ev">{_e(f.evidence)}</dd>
      <dt>Why it matters</dt><dd>{_e(f.rationale)}</dd>
      <dt>Remediation</dt><dd>{_e(f.remediation)}</dd>
      <dt>Mappings</dt><dd class="tags">
        {''.join(f'<span class="tag">800-53 {_e(x)}</span>' for x in f.nist_800_53)}
        {''.join(f'<span class="tag">CSF {_e(x)}</span>' for x in f.nist_csf)}
        <span class="tag">CIS &sect;{_e(f.cis_section)}</span></dd>
    </dl>{exc}
  </div>
</details>"""

    sev = s["open_by_severity"]
    circ = 2 * 3.14159 * 52
    dash = circ * score / 100

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Compliance Report &mdash; {_e(h['hostname'])}</title>
<style>
:root {{
  --bg:#f5f5f2; --card:#ffffff; --ink:#1c1d1f; --muted:#6a6d73; --line:#e3e2dc;
  --pass:#1f7a4d; --fail:#c0392b; --acc:#7b4fb0; --man:#b7791f; --skip:#8a8d93;
  --high:#c0392b; --med:#c87f0a; --lowc:#4a6fa5; --accent:#1d3557; --barbg:#ecebe5;
}}
@media (prefers-color-scheme: dark) {{ :root {{
  --bg:#141517; --card:#1d1f22; --ink:#ececea; --muted:#9a9da3; --line:#2e3034;
  --pass:#4cc38a; --fail:#ff6b5e; --acc:#b392f0; --man:#e6b450; --skip:#7d8087;
  --high:#ff6b5e; --med:#f0a43a; --lowc:#7aa2e3; --accent:#9cc3ff; --barbg:#2a2c30;
}} }}
* {{ box-sizing:border-box }}
body {{ margin:0; background:var(--bg); color:var(--ink);
  font:15px/1.55 -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Inter, sans-serif; }}
.wrap {{ max-width:1040px; margin:0 auto; padding:40px 20px 64px }}
.mono {{ font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size:.86em }}
header {{ display:flex; justify-content:space-between; gap:24px; flex-wrap:wrap; align-items:flex-end;
  border-bottom:2px solid var(--ink); padding-bottom:18px; margin-bottom:28px }}
.eyebrow {{ text-transform:uppercase; letter-spacing:.12em; font-size:11px; color:var(--muted); font-weight:600 }}
h1 {{ font-size:30px; margin:6px 0 4px; letter-spacing:-.02em }}
h2 {{ font-size:13px; text-transform:uppercase; letter-spacing:.12em; color:var(--muted); margin:36px 0 12px }}
.meta {{ display:grid; grid-template-columns:auto auto; gap:2px 14px; font-size:13px; color:var(--muted) }}
.meta b {{ color:var(--ink); font-weight:500 }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:22px }}
.top {{ display:grid; grid-template-columns: 240px 1fr; gap:18px }}
.ring {{ display:flex; flex-direction:column; align-items:center; justify-content:center; text-align:center }}
.ring svg {{ width:150px; height:150px }}
.ring .val {{ font-size:34px; font-weight:700; letter-spacing:-.02em }}
.rating {{ margin-top:10px; font-weight:600; font-size:13px; padding:4px 12px; border-radius:99px }}
.rating.high {{ background:color-mix(in srgb, var(--high) 15%, transparent); color:var(--high) }}
.rating.elev {{ background:color-mix(in srgb, var(--med) 18%, transparent); color:var(--med) }}
.rating.mod {{ background:color-mix(in srgb, var(--lowc) 18%, transparent); color:var(--lowc) }}
.rating.low {{ background:color-mix(in srgb, var(--pass) 15%, transparent); color:var(--pass) }}
.stats {{ display:grid; grid-template-columns:repeat(3,1fr); gap:12px }}
.stat {{ border:1px solid var(--line); border-radius:10px; padding:12px 14px }}
.stat b {{ display:block; font-size:26px; letter-spacing:-.02em }}
.stat span {{ font-size:12px; color:var(--muted) }}
.stat.f b {{ color:var(--fail) }} .stat.p b {{ color:var(--pass) }} .stat.a b {{ color:var(--acc) }}
.stat.m b {{ color:var(--man) }}
.sevrow {{ display:flex; gap:8px; margin-top:14px; flex-wrap:wrap; font-size:13px; color:var(--muted); align-items:center }}
.compare {{ margin-top:18px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:16px }}
.delta {{ font-size:22px; font-weight:700; margin-top:4px }} .delta span {{ font-size:14px; margin-left:8px }}
.delta.up span {{ color:var(--pass) }} .delta.down span {{ color:var(--fail) }}
.cmp-stats {{ display:flex; gap:24px; font-size:14px; color:var(--muted) }} .cmp-stats b {{ color:var(--ink); font-size:20px }}
table {{ width:100%; border-collapse:collapse; font-size:14px }}
td {{ padding:9px 8px; border-bottom:1px solid var(--line) }}
tr:last-child td {{ border-bottom:0 }}
.num {{ text-align:right; white-space:nowrap; font-variant-numeric:tabular-nums }}
.barcell {{ width:28% }}
.bar {{ height:8px; background:var(--barbg); border-radius:99px; overflow:hidden }}
.bar i {{ display:block; height:100%; background:var(--accent) }}
.finding {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--skip);
  border-radius:10px; margin-bottom:8px }}
.finding.s-fail {{ border-left-color:var(--fail) }} .finding.s-pass {{ border-left-color:var(--pass) }}
.finding.s-risk-accepted {{ border-left-color:var(--acc) }} .finding.s-manual, .finding.s-error {{ border-left-color:var(--man) }}
summary {{ list-style:none; cursor:pointer; display:flex; align-items:center; gap:12px; padding:12px 16px }}
summary::-webkit-details-marker {{ display:none }}
.ftitle {{ flex:1; font-weight:500 }}
.fid {{ color:var(--muted); min-width:64px }}
.pill {{ font-size:11px; font-weight:700; letter-spacing:.04em; padding:3px 8px; border-radius:6px; min-width:96px; text-align:center }}
.p-pass {{ color:var(--pass); background:color-mix(in srgb, var(--pass) 13%, transparent) }}
.p-fail {{ color:var(--fail); background:color-mix(in srgb, var(--fail) 13%, transparent) }}
.p-risk-accepted {{ color:var(--acc); background:color-mix(in srgb, var(--acc) 15%, transparent) }}
.p-manual, .p-error {{ color:var(--man); background:color-mix(in srgb, var(--man) 15%, transparent) }}
.p-skipped {{ color:var(--skip); background:color-mix(in srgb, var(--skip) 15%, transparent) }}
.sev {{ font-size:12px; font-weight:600; width:58px; text-align:right }}
.sev-high {{ color:var(--high) }} .sev-medium {{ color:var(--med) }} .sev-low {{ color:var(--lowc) }}
.fbody {{ padding:2px 18px 16px 18px; border-top:1px dashed var(--line) }}
dl {{ display:grid; grid-template-columns:130px 1fr; gap:8px 16px; margin:14px 0 0 }}
dt {{ color:var(--muted); font-size:13px }} dd {{ margin:0 }}
.ev {{ background:var(--barbg); padding:6px 10px; border-radius:6px; overflow-wrap:anywhere }}
.tags {{ display:flex; flex-wrap:wrap; gap:6px }}
.tag {{ font-size:12px; border:1px solid var(--line); border-radius:6px; padding:2px 8px; color:var(--muted) }}
.exc {{ margin-top:12px; padding:10px 12px; border-radius:8px; font-size:13px;
  background:color-mix(in srgb, var(--acc) 10%, transparent) }}
.toolbar {{ display:flex; gap:8px; margin-bottom:12px; flex-wrap:wrap }}
.toolbar button {{ font:inherit; font-size:13px; border:1px solid var(--line); background:var(--card); color:var(--ink);
  padding:5px 12px; border-radius:99px; cursor:pointer }}
.toolbar button.on {{ background:var(--ink); color:var(--bg); border-color:var(--ink) }}
footer {{ margin-top:40px; font-size:12.5px; color:var(--muted); border-top:1px solid var(--line); padding-top:16px }}
@media (max-width:720px) {{
  .top {{ grid-template-columns:1fr }} .stats {{ grid-template-columns:repeat(2,1fr) }}
  dl {{ grid-template-columns:1fr }} .fid {{ display:none }} .pill {{ min-width:0 }}
  summary {{ flex-wrap:wrap; gap:8px }}
}}
@media print {{ details {{ break-inside:avoid }} .toolbar {{ display:none }} }}
</style></head>
<body><div class="wrap">
<header>
  <div><div class="eyebrow">Endpoint Security Compliance Assessment</div>
  <h1>{_e(h['hostname'])}</h1>
  <div class="meta"><span>System</span><b>{_e(h['os_version'])} &middot; {_e(h['model'])} ({_e(h['arch'])})</b>
  <span>Scanned</span><b>{_e(result.scanned_at.replace('T', ' '))}</b>
  <span>Frameworks</span><b>NIST SP 800-53 Rev. 5 &middot; NIST CSF 2.0 &middot; {cis_name}</b></div></div>
  <div class="mono" style="color:var(--muted)">endpointaudit v{_e(result.tool_version)}</div>
</header>

<section class="top">
  <div class="card ring">
    <svg viewBox="0 0 120 120" role="img" aria-label="Compliance score {score}%">
      <circle cx="60" cy="60" r="52" fill="none" stroke="var(--barbg)" stroke-width="10"/>
      <circle cx="60" cy="60" r="52" fill="none" stroke="var(--accent)" stroke-width="10" stroke-linecap="round"
        stroke-dasharray="{dash:.1f} {circ:.1f}" transform="rotate(-90 60 60)"/>
      <text x="60" y="66" text-anchor="middle" font-size="24" font-weight="700" fill="var(--ink)">{score:g}%</text>
    </svg>
    <div class="eyebrow">Risk-weighted score</div>
    <div class="rating {rating_cls}">{_e(s['rating'])}</div>
  </div>
  <div class="card">
    <div class="stats">
      <div class="stat p"><b>{counts['PASS']}</b><span>Passed</span></div>
      <div class="stat f"><b>{counts['FAIL']}</b><span>Failed (open)</span></div>
      <div class="stat a"><b>{counts['RISK ACCEPTED']}</b><span>Risk accepted</span></div>
      <div class="stat m"><b>{counts['MANUAL'] + counts['ERROR']}</b><span>Manual review</span></div>
      <div class="stat"><b>{counts['SKIPPED']}</b><span>Skipped</span></div>
      <div class="stat"><b>{s['pass_rate']:g}%</b><span>Raw pass rate ({s['evaluated']} evaluated)</span></div>
    </div>
    <div class="sevrow">Open findings by severity:
      <span class="sev sev-high" style="width:auto">{sev['High']} High</span> &middot;
      <span class="sev sev-medium" style="width:auto">{sev['Medium']} Medium</span> &middot;
      <span class="sev sev-low" style="width:auto">{sev['Low']} Low</span></div>
  </div>
</section>
{comp_html}

<h2>NIST CSF 2.0 coverage</h2>
<div class="card" style="padding:8px 14px"><table>{cov_rows}</table></div>

<h2>Findings</h2>
<div class="toolbar" id="tb">
  <button class="on" data-f="all">All</button><button data-f="s-fail">Failed</button>
  <button data-f="s-risk-accepted">Risk accepted</button><button data-f="s-manual">Manual</button>
  <button data-f="s-pass">Passed</button>
</div>
<div id="findings">{rows}</div>

<footer>
  <b>Methodology.</b> Each control is tested with read-only operating system commands; no settings are changed.
  The score weights each evaluated control by severity (High&nbsp;3, Medium&nbsp;2, Low&nbsp;1); risk-accepted
  findings count as not passed. Manual and skipped checks are excluded from scoring.
  CIS references point to the benchmark section only; confirm recommendation numbers against the benchmark version in use.
  Risk rating: 2+ open High = High Risk; 1 High or 3+ Medium = Elevated; any other open finding = Moderate.
</footer>
</div>
<script>
document.getElementById('tb').addEventListener('click', e => {{
  const b = e.target.closest('button'); if (!b) return;
  document.querySelectorAll('#tb button').forEach(x => x.classList.toggle('on', x === b));
  document.querySelectorAll('.finding').forEach(d => {{
    const f = b.dataset.f;
    d.style.display = (f === 'all' || d.classList.contains(f) || (f === 's-manual' && d.classList.contains('s-error'))) ? '' : 'none';
  }});
}});
</script>
</body></html>"""
