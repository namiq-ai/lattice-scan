# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Update state, antivirus, unnamed products, per-program results and messages that must not contradict themselves."""
import datetime as dt, sys, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import cli, windows as w, windows_posture as wp, windows_updates as wu  # noqa: E402
from test_windows_posture import NETSTAT, TASKS, Reg, fw  # noqa: E402

DAY = "2026-12-02"


def os_info(build="19045", ubr=6466, edition="CoreSingleLanguage", server=False):
    return {"version": f"10.0.{build}.{ubr}", "server": server, "edition": edition}


def inventory(packages, family="windows"):
    return {"family": family, "manager": family, "packages": packages, "copies": {}, "snaps": {}, "images": [], "imageDetails": {}, "host": {}, "osInfo": {}, "defender": {}, "kernel": ""}


class Updates(unittest.TestCase):
    def test_an_old_windows_10_is_behind_and_out_of_standard_support(self):
        s = wu.status(os_info(), DAY)
        self.assertTrue(s["behind"] and s["attention"])
        text = " ".join(s["lines"])
        self.assertIn("BEHIND", text)
        self.assertIn("19045.7846", text)
        self.assertIn("Extended Security Updates", text)

    def test_a_current_build_is_never_called_up_to_date(self):
        s = wu.status(os_info("26200", 9974, "Professional"), DAY)
        self.assertIs(s["behind"], False)
        self.assertFalse(s["attention"])
        self.assertIn("does not show it is up to date", " ".join(s["lines"]))
        self.assertIn("2027-10-12", " ".join(s["lines"]))

    def test_support_end_depends_on_the_edition(self):
        self.assertIn("ended on 2026-10-13", " ".join(wu.status(os_info("26100", 9974, "Professional"), DAY)["lines"]))
        self.assertIn("until 2027-10-12", " ".join(wu.status(os_info("26100", 9974, "Enterprise"), DAY)["lines"]))
        self.assertIn("until 2029-10-09", " ".join(wu.status(os_info("26100", 9974, "EnterpriseS"), DAY)["lines"]))
        self.assertNotIn("support", " ".join(wu.status(os_info("26100", 9974, ""), DAY)["lines"]).replace("support.", ""))
        self.assertIn("2034-11-14", " ".join(wu.status(os_info("26100", 33822, "ServerDatacenter", True), DAY)["lines"]))

    def test_unknown_build_and_old_table(self):
        s = wu.status(os_info("29999", 1), DAY)
        self.assertIsNone(s["behind"])
        self.assertIn("no update data", s["lines"][0])
        later = (dt.date.fromisoformat(wu.TABLE_DATE) + dt.timedelta(days=wu.STALE_AFTER + 1)).isoformat()
        self.assertIn("days old", " ".join(wu.status(os_info(), later)["lines"]))

    def test_the_last_installed_update_is_the_newest_installed_one(self):
        base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages"
        v = {}
        for name, state, day in (("Package_for_RollupFix~a", 112, 20), ("Package_for_RollupFix~b", 80, 25), ("Package_for_Other~c", 112, 28)):
            t = int((dt.datetime(2025, 11, day) - dt.datetime(1601, 1, 1)).total_seconds()) * 10_000_000
            v.update({(f"{base}\\{name}", "CurrentState"): state, (f"{base}\\{name}", "InstallTimeHigh"): t >> 32, (f"{base}\\{name}", "InstallTimeLow"): t & 0xFFFFFFFF})
        self.assertEqual(wu.last_installed(Reg(v), w.HKLM), "2025-11-20")
        self.assertEqual(wu.last_installed(Reg({}), w.HKLM), "")


def runner(av, rc=0):
    def run(cmd, timeout=60):
        if cmd[0].endswith("powershell.exe"):
            return rc, av
        return (0, NETSTAT) if cmd[0].endswith("netstat.exe") else (0, TASKS)
    return run


OFF = {(wp.REALTIME, "DisableRealtimeMonitoring"): 1}


class Antivirus(unittest.TestCase):
    def signals(self, reg, run):
        d = wp.collect(Reg(reg), run, today=DAY)
        return d, [o for o in d["observations"] if o["topic"] == "antivirus"]

    def test_defender_off_with_another_product_on(self):
        d, o = self.signals({**fw(1), **OFF}, runner("Windows Defender|393472\nExample Antivirus|266240\n"))
        self.assertEqual([x["level"] for x in o], ["note"])
        self.assertIn("Example Antivirus", o[0]["text"])
        self.assertIn("Example Antivirus: on", wp.render(d))

    def test_no_product_on(self):
        _, o = self.signals({**fw(1), **OFF}, runner("Windows Defender|393472\n"))
        self.assertEqual(o[0]["level"], "attention")
        self.assertIn("no antivirus as on", o[0]["text"])

    def test_list_not_read_is_never_an_all_clear(self):
        for run in (runner("", -1), runner(""), runner("garbage")):
            d, o = self.signals({**fw(1), **OFF}, run)
            self.assertEqual(o[0]["level"], "attention")
            self.assertIn("no other antivirus could be confirmed", o[0]["text"])
            self.assertIn("ANTIVIRUS  (as Windows Security reports it)\n  not read", wp.render(d))

    def test_a_setting_that_disagrees_and_old_definitions(self):
        _, o = self.signals({**fw(1), **OFF}, runner("Windows Defender|397568\n"))
        self.assertIn("check which is true", o[0]["text"])
        _, o = self.signals(fw(1), runner("Windows Defender|397584\n"))
        self.assertIn("Out-of-date definitions", o[0]["text"])

    def test_posture_raises_an_old_build(self):
        reg = {**fw(1), (w.VERSION_KEY, "CurrentBuildNumber"): "19045", (w.VERSION_KEY, "UBR"): 6466}
        d = wp.collect(Reg(reg), runner("Windows Defender|397568\n"), today=DAY)
        self.assertTrue(any(o["topic"] == "updates" and "BEHIND" in o["text"] for o in d["observations"]))
        self.assertIn("WINDOWS UPDATES", wp.render(d))


class Unnamed(unittest.TestCase):
    def test_multiple_products_is_never_ruled_out(self):
        for family, vendor, names in (("windows", "Check Point", ["check point vpn"]), ("debian", "Check Point", ["checkpoint-agent"]), ("windows", "F5", ["f5vpn"]),
                                      ("debian", "Mozilla", ["firefox"]), ("windows", "SAP", ["sapgui"]), ("windows", "Check Point", ["some tool"])):
            inv = inventory({n: "1.0" for n in names}, family)
            e = {"cve": "CVE-2026-0001", "vendor": vendor, "product": "Multiple Products"}
            self.assertIsNone(cli.name_candidate(e, inv))
            self.assertTrue(cli.not_checked(e, inv), (family, vendor))
            self.assertIn("NOT CHECKED: CISA names no single product", cli.why_not(e, inv))
            self.assertNotIn("needs all of", cli.why_not(e, inv))


class Messages(unittest.TestCase):
    def test_words_that_are_present_are_not_called_needed(self):
        inv = inventory({"openssh-client": "1:9.6"}, "debian")
        text = cli.why_not({"cve": "CVE-2026-0001", "vendor": "OpenBSD", "product": "OpenSSH"}, inv)
        self.assertNotIn("needs all of", text)
        self.assertIn("hold openssh", text)

    def test_windows_wording(self):
        inv = inventory({"some tool": "1.0"})
        text = cli.why_not({"cve": "CVE-2026-0001", "vendor": "Example", "product": "Widgetron"}, inv)
        self.assertIn("this PC has none of them among 1 installed programs", text)
        self.assertNotIn("snap", text)
        with mock.patch.object(cli.sys, "platform", "win32"):
            self.assertEqual(cli.command(), "py -m lattice_scan")
            self.assertIn("not labelled on Windows yet", cli.with_exposure({}, ["some tool"], inv)["exposure"]["text"])
            said = cli.with_exposure({}, ["Google Chrome 1.0"], inv)["exposure"]
            self.assertEqual(said["class"], "unknown")
            self.assertIn("page or file you open", said["text"])

    def test_every_programs_result_is_named(self):
        inv = inventory({"google chrome": "158.0.8127.89", "microsoft edge": "158.0.4370.45"})
        e = {"cve": "CVE-2026-0001", "vendor": "Google", "product": "Chromium", "ranges": [{"product": "google/chrome", "end_excluding": "157.0.8103.50"}], "affected": ["google/chrome"]}
        r = w.check(e, inv)
        self.assertEqual(r["verdict"], "undetermined")
        self.assertIn("Edge", r["why"])
        self.assertIn("Google Chrome 158.0.8127.89 is outside", r["why"])


class Reviewed(unittest.TestCase):
    def test_bitdefender_is_not_defender(self):
        d = wp.collect(Reg({**fw(1), **OFF}), runner("Windows Defender|393472\nBitdefender Antivirus|266240\n"), today=DAY)
        o = [x for x in d["observations"] if x["topic"] == "antivirus"]
        self.assertEqual([x["level"] for x in o], ["note"])
        self.assertIn("Bitdefender", o[0]["text"])

    def test_education_and_trial_editions_keep_their_dates(self):
        for edition in ("Education", "EducationN", "ProfessionalEducation"):
            self.assertIn("support", " ".join(wu.status(os_info("26100", 9974, edition), "2027-11-01")["lines"]).lower(), edition)
        self.assertIn("ended on 2027-10-12", " ".join(wu.status(os_info("26100", 9974, "Education"), "2027-11-01")["lines"]))
        self.assertIn("until 2029-10-09", " ".join(wu.status(os_info("26100", 9974, "EnterpriseSEval"), "2027-11-01")["lines"]))
        self.assertIn("until 2028-10-10", " ".join(wu.status(os_info("26200", 9974, "ProfessionalWorkstation"), DAY)["lines"]).replace("2027-10-12", "2028-10-10"))
        self.assertNotIn("supported", " ".join(wu.status(os_info("26100", 9974, "IoTEnterpriseSK"), DAY)["lines"]))

    def test_a_component_that_is_absent_is_the_reason(self):
        inv = inventory({"openssh-client": "1:9.6"}, "debian")
        e = {"cve": "CVE-2026-0001", "vendor": "OpenBSD", "product": "OpenSSH"}
        with mock.patch.object(cli, "identity_match", return_value=("absent", "openssh-server is not installed")):
            self.assertIn("not the component the flaw is in (openssh-server", cli.why_not(e, inv))
            self.assertFalse(cli.not_checked({**e, "product": "Multiple Products"}, inv))


class VendorBuild(unittest.TestCase):
    CHROME = "google-chrome-stable 158.0.8127.36-1"

    def run_check(self, version, verdict, installed=None, ranges=True, row="CANDIDATE"):
        inv = inventory({"google-chrome-stable": version}, "debian")
        e = {"cve": "CVE-2026-0001", "ranges": [{"product": "google/chrome", "end_excluding": "157.0.8103.50"}] if ranges else []}
        imp = {"installed": installed or [f"google-chrome-stable {version}"], "versionCheck": {"verdict": verdict, "why": "earlier"}}
        rows = [["CVE-2026-0001", "yes", "-", "-", "-", "-", "x", row, "earlier"]]
        with mock.patch.object(cli, "append"):
            cli.vendor_build_checks(inv, [(e, "", imp)], rows)
        return imp["versionCheck"], rows[0]

    def test_past_the_fix(self):
        vc, _ = self.run_check("158.0.8127.36-1", "undetermined")
        self.assertEqual(vc["verdict"], "outside-range")
        self.assertIn("google-chrome-stable 158.0.8127.36-1 is outside", vc["why"])

    def test_an_old_chrome_overrides_a_fixed_distribution_package(self):
        vc, row = self.run_check("150.0.1.1-1", "outside-range", ["google-chrome-stable 150.0.1.1-1", "libxslt 1.1"], row="FIXED")
        self.assertEqual((vc["verdict"], row[7]), ("in-range", "CANDIDATE"))

    def test_chrome_that_cannot_be_compared_is_never_shown_fixed(self):
        vc, row = self.run_check("158.0.8127.36-1", "outside-range", [self.CHROME, "libxslt 1.1"], ranges=False, row="FIXED")
        self.assertEqual((vc["verdict"], row[7]), ("undetermined", "CANDIDATE"))

    def test_an_old_chrome_inside_an_image_is_never_shown_fixed(self):
        for entry in ("google-chrome-stable (image web:1) 120.0.1.1-1", "google-chrome-stable 120.0.1.1-1 (image web:1)"):
            vc, row = self.run_check("158.0.8127.36-1", "outside-range", ["chromium 160.0", entry], row="FIXED")
            self.assertEqual((vc["verdict"], row[7]), ("in-range", "CANDIDATE"), entry)
            self.assertIn("(image web:1) is inside", vc["why"])

    def test_every_copy_is_judged_and_a_known_finding_stays_recorded(self):
        inv = inventory({"google-chrome-stable": "158.0.8127.36-1"}, "debian")
        e = {"cve": "CVE-2026-0001", "ranges": [{"product": "google/chrome", "end_excluding": "157.0.8103.50"}]}
        imp = {"installed": [self.CHROME, "google-chrome-stable (image web:1) 120.0.1.1-1"], "versionCheck": {"verdict": "outside-range", "why": "x", "basis": "distribution", "reason": "fixed-in-earlier-release"}}
        rows = [["CVE-2026-0001", "yes", "-", "-", "-", "-", "x", "FIXED", "x"]]
        with mock.patch.object(cli, "append"):
            cli.vendor_build_checks(inv, [(e, "", imp)], rows, {"CVE-2026-0001"})
        self.assertEqual((imp["versionCheck"]["verdict"], rows[0][7]), ("in-range", "RECORDED"))
        self.assertNotIn("reason", imp["versionCheck"])
        self.assertEqual(imp["versionCheck"]["basis"], "vendor-build")

    def test_another_packages_changelog_never_calls_an_old_chrome_likely_fixed(self):
        for chrome in ("google-chrome-stable 150.0.1.1-1", "google-chrome-stable (image web:1) 120.0.1.1-1"):
            for old, extra in (("outside-range", {"basis": "distribution"}), ("in-range", {})):
                inv = inventory({"google-chrome-stable": "150.0.1.1-1"}, "debian")
                e = {"cve": "CVE-2026-0001", "ranges": [{"product": "google/chrome", "end_excluding": "157.0.8103.50"}]}
                imp = {"installed": ["chromium 157.0.8103.50-1~deb13u1", chrome], "changelogNamesCve": ["chromium"], "versionCheck": {"verdict": old, "why": "x", **extra}}
                with mock.patch.object(cli, "append"):
                    cli.vendor_build_checks(inv, [(e, "", imp)], [])
                self.assertEqual(imp["versionCheck"]["verdict"], "in-range")
                self.assertIsNone(cli.refine(imp), (chrome, old))

    def test_a_chrome_past_the_fix_does_not_clear_other_packages(self):
        vc, _ = self.run_check("158.0.8127.36-1", "in-range", [self.CHROME, "chromium 150.0"])
        self.assertEqual(vc["verdict"], "in-range")
        self.assertIn("google-chrome-stable", vc["why"])


if __name__ == "__main__":
    unittest.main()
