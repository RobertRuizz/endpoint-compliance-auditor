"""Windows check tests. Canned output, so they run on any OS."""
import json
import unittest

from endpointaudit import windows as W
from endpointaudit.core import Status
from endpointaudit.demo import windows_fixtures
from endpointaudit.engine import compare, run_checks
from endpointaudit.report import render_html
from endpointaudit.runner import FixtureRunner


def ps_key(script):
    return " ".join(W.PS + [script])


def reg_out(key, name, kind, data):
    return (0, f"\r\n{key}\r\n    {name}    {kind}    {data}\r\n")


class TestHelpers(unittest.TestCase):
    def test_reg_dword_parsed_as_decimal(self):
        r = FixtureRunner({" ".join(W.reg_cmd(W.POL_SYS, "EnableLUA")): reg_out(W.POL_SYS, "EnableLUA", "REG_DWORD", "0xff")})
        self.assertEqual(W._reg(r, W.POL_SYS, "EnableLUA"), "255")

    def test_reg_missing_value_is_none(self):
        self.assertIsNone(W._reg(FixtureRunner({}), W.POL_SYS, "EnableLUA"))

    def test_reg_reads_64bit_view(self):
        self.assertIn("/reg:64", W.reg_cmd(W.POL_SYS, "x"))

    def test_scripts_avoid_double_quotes(self):
        # Windows argument quoting turns " into \" ; single quotes only keeps scripts intact.
        for s in (W.PS_HOST, W.PS_DEFENDER, W.PS_FIREWALL, W.PS_ACCOUNTS, W.PS_DEVICEGUARD, W.PS_PENDING_UPDATES):
            self.assertNotIn('"', s)


class TestWindowsChecks(unittest.TestCase):
    def test_firewall_one_profile_off(self):
        r = FixtureRunner({ps_key(W.PS_FIREWALL): (0, json.dumps([
            {"Name": "Domain", "Enabled": "True"}, {"Name": "Public", "Enabled": "False"}]))})
        st, ev = W.t_firewall(r)
        self.assertEqual(st, Status.FAIL)
        self.assertIn("Public", ev)

    def test_third_party_av_is_manual_not_fail(self):
        r = FixtureRunner({ps_key(W.PS_DEFENDER): (0, json.dumps(
            {"rtp": False, "age": 30, "tamper": False, "av": ["Windows Defender", "Norton 360"]}))})
        self.assertEqual(W.t_defender_rtp(r)[0], Status.MANUAL)
        self.assertEqual(W.t_defender_sigs(r)[0], Status.MANUAL)
        self.assertEqual(W.t_tamper(r)[0], Status.MANUAL)

    def test_no_av_at_all_fails(self):
        r = FixtureRunner({ps_key(W.PS_DEFENDER): (0, json.dumps({"rtp": False, "av": ["Windows Defender"]}))})
        self.assertEqual(W.t_defender_rtp(r)[0], Status.FAIL)

    def test_admin_detected_by_sid_even_when_filtered_by_uac(self):
        r = FixtureRunner({"whoami /groups": (0, "BUILTIN\\Administrators Alias S-1-5-32-544 Group used for deny only")})
        self.assertEqual(W.t_daily_admin(r)[0], Status.FAIL)
        r = FixtureRunner({"whoami /groups": (0, "BUILTIN\\Users Alias S-1-5-32-545 Mandatory group")})
        self.assertEqual(W.t_daily_admin(r)[0], Status.PASS)

    def test_smb1_client_driver(self):
        key = " ".join(W.reg_cmd(rf"{W.HKLM}\SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start"))
        self.assertEqual(W.t_smb1(FixtureRunner({key: reg_out("k", "Start", "REG_DWORD", "0x2")}))[0], Status.FAIL)
        self.assertEqual(W.t_smb1(FixtureRunner({key: reg_out("k", "Start", "REG_DWORD", "0x4")}))[0], Status.PASS)
        self.assertEqual(W.t_smb1(FixtureRunner({}))[0], Status.PASS)

    def test_rdp_without_nla_called_out(self):
        r = FixtureRunner({" ".join(W.reg_cmd(W.TS, "fDenyTSConnections")): reg_out(W.TS, "fDenyTSConnections", "REG_DWORD", "0x0")})
        st, ev = W.t_rdp(r)
        self.assertEqual(st, Status.FAIL)
        self.assertIn("WITHOUT", ev)

    def test_lockout_never_fails(self):
        r = FixtureRunner({"net accounts": (0, "Minimum password length:   14\nLockout threshold:   Never\n")})
        self.assertEqual(W.t_lockout(r)[0], Status.FAIL)
        self.assertEqual(W.t_pw_length(r)[0], Status.PASS)

    def test_pending_updates_single_title_and_defender_noise(self):
        r = FixtureRunner({ps_key(W.PS_PENDING_UPDATES): (0, json.dumps(
            ["Security Intelligence Update for Microsoft Defender Antivirus - KB2267602"]))})
        self.assertEqual(W.t_pending_updates(r)[0], Status.PASS)
        r = FixtureRunner({ps_key(W.PS_PENDING_UPDATES): (0, '"2026-11 Cumulative Update (KB1)"')})
        self.assertEqual(W.t_pending_updates(r)[0], Status.FAIL)

    def test_bitlocker_unavailable_on_home_is_manual(self):
        r = FixtureRunner({"manage-bde -status C:": (127, "command not found: manage-bde")})
        self.assertEqual(W.t_bitlocker(r)[0], Status.MANUAL)

    def test_audit_policy_parsing(self):
        cmd = f"auditpol /get /subcategory:{W.AUDIT_LOGON_GUID}"
        ok = FixtureRunner({cmd: (0, "Logon/Logoff\n  Logon     Success and Failure\n")})
        weak = FixtureRunner({cmd: (0, "Logon/Logoff\n  Logon     No Auditing\n")})
        self.assertEqual(W.t_audit_logon(ok)[0], Status.PASS)
        st, ev = W.t_audit_logon(weak)
        self.assertEqual(st, Status.FAIL)
        self.assertIn("No Auditing", ev)


class TestWindowsScan(unittest.TestCase):
    def test_catalog_well_formed(self):
        ids = [c.id for c in W.WINDOWS_CHECKS]
        self.assertEqual(len(ids), len(set(ids)))
        for c in W.WINDOWS_CHECKS:
            self.assertTrue(c.id.startswith("WIN-"))
            self.assertIn(c.severity, ("High", "Medium", "Low"))
            self.assertTrue(c.nist_800_53 and c.nist_csf and c.rationale and c.remediation, c.id)

    def test_demo_scan_has_no_errors_and_improves(self):
        before = run_checks(FixtureRunner(windows_fixtures(False)), is_root=True, platform="windows")
        after = run_checks(FixtureRunner(windows_fixtures(True)), is_root=True, platform="windows")
        for res in (before, after):
            self.assertFalse([f.id for f in res.findings if f.status == Status.ERROR])
        self.assertEqual(before.host["platform"], "windows")
        self.assertGreater(compare(before, after)["score_delta"], 40)

    def test_admin_only_checks_skipped_without_elevation(self):
        res = run_checks(FixtureRunner(windows_fixtures()), is_root=False, platform="windows")
        skipped = {f.id for f in res.findings if f.status == Status.SKIPPED}
        self.assertEqual(skipped, {c.id for c in W.WINDOWS_CHECKS if c.requires_root})
        self.assertIn("Administrator", next(f for f in res.findings if f.id == "WIN-001").evidence)

    def test_report_names_windows_benchmark(self):
        res = run_checks(FixtureRunner(windows_fixtures()), is_root=True, platform="windows")
        self.assertIn("CIS Microsoft Windows Benchmark", render_html(res))


if __name__ == "__main__":
    unittest.main()
