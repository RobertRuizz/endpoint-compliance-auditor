"""Unit tests. They use canned macOS output, so they run on Linux CI too."""
import csv
import datetime as dt
import json
import os
import tempfile
import unittest

from endpointaudit import checks as C
from endpointaudit.checks import CHECKS, Status
from endpointaudit.demo import fixtures
from endpointaudit.engine import compare, run_checks, summarize
from endpointaudit.report import render_html, write_poam
from endpointaudit.runner import FixtureRunner

FW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def runner(**overrides):
    return FixtureRunner(dict(overrides))


class TestIndividualChecks(unittest.TestCase):
    def test_filevault(self):
        self.assertEqual(C.t_filevault(runner(**{"fdesetup status": (0, "FileVault is On.")}))[0], Status.PASS)
        self.assertEqual(C.t_filevault(runner(**{"fdesetup status": (0, "FileVault is Off.")}))[0], Status.FAIL)
        self.assertEqual(C.t_filevault(runner())[0], Status.ERROR)

    def test_sip_custom_configuration_fails(self):
        out = "System Integrity Protection status: unknown (Custom Configuration)."
        self.assertEqual(C.t_sip(runner(**{"csrutil status": (0, out)}))[0], Status.FAIL)

    def test_firewall_states(self):
        for state, expected in (("0", Status.FAIL), ("1", Status.PASS), ("2", Status.PASS)):
            r = runner(**{f"{FW} --getglobalstate": (0, f"Firewall is x. (State = {state})")})
            self.assertEqual(C.t_firewall(r)[0], expected)

    def test_stealth_both_output_styles(self):
        for out, expected in (("Stealth mode enabled", Status.PASS), ("Stealth mode disabled", Status.FAIL),
                              ("Firewall stealth mode is on", Status.PASS), ("Firewall stealth mode is off", Status.FAIL)):
            self.assertEqual(C.t_stealth(runner(**{f"{FW} --getstealthmode": (0, out)}))[0], expected, out)

    def test_netstat_ignores_loopback_and_established(self):
        out = ("tcp4  0 0  127.0.0.1.22   *.*   LISTEN\n"
               "tcp6  0 0  ::1.5900       *.*   LISTEN\n"
               "tcp4  0 0  10.0.0.5.51000 1.2.3.4.22 ESTABLISHED\n")
        r = runner(**{"netstat -an -p tcp": (0, out)})
        self.assertEqual(C._port_closed(22, "SSH")(r)[0], Status.PASS)
        self.assertEqual(C._port_closed(5900, "VNC")(r)[0], Status.PASS)

    def test_netstat_detects_wildcard_listener(self):
        r = runner(**{"netstat -an -p tcp": (0, "tcp6  0 0  *.22  *.*  LISTEN")})
        self.assertEqual(C._port_closed(22, "SSH")(r)[0], Status.FAIL)

    def test_update_keys_unset_is_manual(self):
        test = C._all_keys_enabled(C.SU, ["AutomaticCheckEnabled"], "x")
        self.assertEqual(test(runner())[0], Status.MANUAL)

    def test_screen_lock(self):
        key = "sysadminctl -screenLock status"
        self.assertEqual(C.t_lock_delay(runner(**{key: (0, "screenLock delay is immediate")}))[0], Status.PASS)
        self.assertEqual(C.t_lock_delay(runner(**{key: (0, "screenLock delay is 5 seconds")}))[0], Status.PASS)
        self.assertEqual(C.t_lock_delay(runner(**{key: (0, "screenLock delay is 60 seconds")}))[0], Status.FAIL)
        self.assertEqual(C.t_lock_delay(runner(**{key: (0, "screenLock is off")}))[0], Status.FAIL)

    def test_major_upgrade_is_not_a_missing_patch(self):
        upgrade_only = "* Label: macOS 27.2.1-26B131\n\tTitle: macOS 27.2.1"
        mixed = upgrade_only + "\n* Label: macOS Tahoe 26.7.3-25G342\n* Label: Safari27.2TahoeAuto-27.2"
        base = {"sw_vers -productVersion": (0, "26.6.2")}
        st, ev = C.t_up_to_date(runner(**base, **{"softwareupdate -l": (0, upgrade_only)}))
        self.assertEqual(st, Status.PASS)
        self.assertIn("not counted", ev)
        st, ev = C.t_up_to_date(runner(**base, **{"softwareupdate -l": (0, mixed)}))
        self.assertEqual(st, Status.FAIL)
        self.assertIn("2 pending", ev)

    def test_admin_check_uses_sudo_user(self):
        os.environ["SUDO_USER"] = "robert"
        try:
            r = runner(**{"id -Gn robert": (0, "staff admin")})
            st, ev = C.t_admin(r)
        finally:
            del os.environ["SUDO_USER"]
        self.assertEqual(st, Status.FAIL)
        self.assertIn("robert", ev)

    def test_idle_time_never_fails(self):
        key = "defaults -currentHost read com.apple.screensaver idleTime"
        self.assertEqual(C.t_idle(runner(**{key: (0, "0")}))[0], Status.FAIL)
        self.assertEqual(C.t_idle(runner(**{key: (0, "1200")}))[0], Status.PASS)


class TestEngine(unittest.TestCase):
    def test_catalog_is_well_formed(self):
        ids = [c.id for c in CHECKS]
        self.assertEqual(len(ids), len(set(ids)))
        for c in CHECKS:
            self.assertIn(c.severity, ("High", "Medium", "Low"))
            self.assertTrue(c.nist_800_53 and c.nist_csf and c.remediation and c.rationale, c.id)

    def test_root_checks_skipped_without_sudo(self):
        res = run_checks(FixtureRunner(fixtures()), is_root=False)
        skipped = {f.id for f in res.findings if f.status == Status.SKIPPED}
        self.assertEqual(skipped, {c.id for c in CHECKS if c.requires_root})

    def test_exception_accepts_risk_until_expiry(self):
        exc = {"MAC-024": {"justification": "j", "approved_by": "a", "expires": "2027-01-01"}}
        before = run_checks(FixtureRunner(fixtures()), is_root=True, exceptions=exc, today=dt.date(2026, 12, 1))
        after = run_checks(FixtureRunner(fixtures()), is_root=True, exceptions=exc, today=dt.date(2027, 2, 1))
        get = lambda r: next(f for f in r.findings if f.id == "MAC-024")
        self.assertEqual(get(before).status, Status.RISK_ACCEPTED)
        self.assertEqual(get(after).status, Status.FAIL)
        self.assertIn("expired", get(after).exception["note"])

    def test_score_is_severity_weighted(self):
        f = run_checks(FixtureRunner(fixtures()), is_root=True).findings
        for x in f:
            x.status = Status.PASS
        f[0].status = Status.FAIL  # MAC-001 is High (weight 3)
        s = summarize(f)
        total = sum(C.SEVERITY_WEIGHT[x.severity] for x in f)
        self.assertAlmostEqual(s["score"], round(100 * (total - 3) / total, 1))
        self.assertEqual(s["rating"], "Elevated Risk")

    def test_before_after_comparison(self):
        b = run_checks(FixtureRunner(fixtures(False)), is_root=True)
        a = run_checks(FixtureRunner(fixtures(True)), is_root=True)
        cmp = compare(b, a)
        self.assertGreater(cmp["score_delta"], 0)
        self.assertIn("MAC-001", cmp["remediated"])
        self.assertEqual(cmp["regressed"], [])
        self.assertEqual(cmp["still_open"], ["MAC-024"])

    def test_broken_check_becomes_error_not_crash(self):
        def boom(_):
            raise RuntimeError("bad")
        bad = C.Check("X-1", "t", "c", "Low", "r", "m", ("CM-6",), ("PR.PS-01",), "2", boom)
        res = run_checks(runner(), is_root=True, checks=[bad])
        self.assertEqual(res.findings[0].status, Status.ERROR)


class TestReports(unittest.TestCase):
    def test_poam_rows_and_due_dates(self):
        res = run_checks(FixtureRunner(fixtures()), is_root=True)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.csv")
            n = write_poam(res, path)
            with open(path, encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        self.assertEqual(n, len(rows))
        self.assertEqual(n, sum(1 for f in res.findings if f.status == Status.FAIL))
        high = next(r for r in rows if r["Severity"] == "High")
        delta = dt.date.fromisoformat(high["Scheduled Completion"]) - dt.date.fromisoformat(high["Detected"])
        self.assertEqual(delta.days, 30)

    def test_html_escapes_evidence(self):
        res = run_checks(FixtureRunner(fixtures()), is_root=True)
        res.findings[0].evidence = "<script>alert(1)</script>"
        self.assertNotIn("<script>alert(1)", render_html(res))

    def test_json_round_trip(self):
        from endpointaudit.engine import ScanResult
        res = run_checks(FixtureRunner(fixtures()), is_root=True)
        again = ScanResult.from_dict(json.loads(json.dumps(res.to_dict())))
        self.assertEqual(again.summary["score"], res.summary["score"])


if __name__ == "__main__":
    unittest.main()
