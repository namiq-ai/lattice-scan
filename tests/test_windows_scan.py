# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Reading and judging a Windows PC from an invented registry."""
import io, sys, unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import cli, windows as w  # noqa: E402

UN = w.UNINSTALL[0][1]


class Reg:
    def __init__(self, build="26100", ubr=5000, kind="Client", apps=(), engine="1.1.26030.3008", office=""):
        self.v = {(w.VERSION_KEY, "CurrentBuildNumber"): build, (w.VERSION_KEY, "UBR"): ubr, (w.VERSION_KEY, "InstallationType"): kind,
                  (w.VERSION_KEY, "ProductName"): "Windows 10 Pro", (w.VERSION_KEY, "DisplayVersion"): "24H2",
                  (w.DEFENDER_KEY + r"\Signature Updates", "EngineVersion"): engine,
                  (w.DEFENDER_KEY, "InstallLocation"): "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26030.3011-0\\"}
        if office:
            self.v[(w.OFFICE_KEY, "VersionToReport")] = office
        self.keys = []
        for i, (name, version) in enumerate(apps or [("Some Tool", "1.0")]):
            self.v[(UN + f"\\k{i}", "DisplayName")] = name
            self.v[(UN + f"\\k{i}", "DisplayVersion")] = version
            self.keys.append(f"k{i}")

    def value(self, hive, path, name):
        return self.v.get((path, name)) if hive == w.HKLM else None

    def subkeys(self, hive, path):
        return self.keys if (hive, path) == (w.HKLM, UN) else []

    def exists(self, hive, path):
        return False


def entry(vendor="Microsoft", product="Windows", ranges=()):
    return {"cve": "CVE-2026-0001", "vendor": vendor, "product": product, "ranges": list(ranges), "affected": [r["product"] for r in ranges]}


def rng(product, end, **more):
    return {"product": product, "end_excluding": end, **more}


W11 = rng("microsoft/windows_11_24h2", "10.0.26100.7781")


class Read(unittest.TestCase):
    def test_windows_11_is_named_and_mapped(self):
        inv = w.collect(Reg())
        self.assertEqual(inv["osInfo"]["release"], "windows_11_24h2")
        self.assertIn("Windows 11", inv["os"])
        self.assertEqual(inv["defender"], {"engine": "1.1.26030.3008", "platform": "4.18.26030.3011"})

    def test_server_and_client_share_a_build_but_not_a_name(self):
        self.assertEqual(w.read_os(Reg(kind="Server"))["release"], "windows_server_2025")
        self.assertEqual(w.read_os(Reg(build="19045"))["release"], "windows_10_22h2")

    def test_programs(self):
        apps, _ = w.read_apps(Reg(apps=[("WinRAR 7.11 (64-bit)", "7.11.0"), ("7-Zip 24.09 (x64)", "24.09"), ("Google Chrome", "156.0.1.2"),
                                        ("Notepad++ (64-bit x64)", "8.8.1"), ("Adobe Acrobat (64-bit)", "26.001.21367"), ("Some Tool 3.2.1 (x64)", "3.2.1"), ("Google Chrome", "158.0.0.1")]))
        self.assertEqual(apps["winrar"], "7.11.0")
        self.assertEqual(apps["google chrome"], "156.0.1.2")   # the older copy is the one reported
        self.assertEqual(apps["notepad++"], "8.8.1")
        self.assertIn("adobe acrobat", apps)
        self.assertIn("some tool", apps)

    def test_no_build_gives_nothing(self):
        self.assertEqual(w.collect(Reg(build="")), {})


class Judge(unittest.TestCase):
    def test_below_and_at_the_fixed_build(self):
        self.assertEqual(w.check(entry(ranges=[W11]), w.collect(Reg(ubr=7000)))["verdict"], "in-range")
        self.assertEqual(w.check(entry(ranges=[W11]), w.collect(Reg(ubr=7781)))["verdict"], "outside-range")

    def test_a_release_no_range_names_is_never_outside(self):
        inv = w.collect(Reg(build="19045"))
        self.assertTrue(w.parts(entry(ranges=[W11]), inv))
        self.assertEqual(w.check(entry(ranges=[W11]), inv)["verdict"], "undetermined")

    def test_the_recent_list_has_names_only(self):
        inv = w.collect(Reg(apps=[("WinRAR 7.11 (64-bit)", "7.11.0"), ("Google Chrome", "156.0.1.2"), ("Microsoft Edge", "156.0.1.2")]))
        for vendor, product, n in (("Microsoft", "Windows", 1), ("RARLAB", "WinRAR", 1), ("Google", "Chromium V8", 2), ("Microsoft", "Defender", 1), ("Drupal", "Core", 0),
                                   ("Microsoft", "SharePoint Server", 0), ("Microsoft", "Office", 0)):
            self.assertEqual(len(w.parts({"cve": "x", "vendor": vendor, "product": product}, inv)), n, product)

    def test_apps_and_defender(self):
        inv = w.collect(Reg(apps=[("WinRAR 7.11 (64-bit)", "7.11.0"), ("Notepad++ (64-bit x64)", "8.9")]))
        self.assertEqual(w.check(entry("RARLAB", "WinRAR", [rng("rarlab/winrar", "7.12")]), inv)["verdict"], "in-range")
        self.assertEqual(w.check(entry("Notepad++", "Notepad++", [rng("notepad-plus-plus/notepad\\+\\+", "8.8.9")]), inv)["verdict"], "outside-range")
        d = entry("Microsoft", "Defender", [rng("microsoft/malware_protection_engine", "1.1.26040.8", start_including="1.1.26030.3008")])
        self.assertEqual(w.check(d, inv)["verdict"], "in-range")

    def test_office_without_ranges_is_undetermined_and_edge_is_not_judged_by_chrome(self):
        inv = w.collect(Reg(office="16.0.18227.20162", apps=[("Microsoft Edge", "156.0.1.2")]))
        e = {"cve": "x", "vendor": "Microsoft", "product": "Office", "ranges": [], "affected": ["microsoft/365_apps"]}
        self.assertEqual(w.check(e, inv)["verdict"], "undetermined")
        self.assertEqual(w.check(entry("Google", "Chromium", [rng("google/chrome", "157.0.8103.50")]), inv)["verdict"], "undetermined")


class FoundInReview(unittest.TestCase):
    """Each of these once read as safer than it was."""

    def full(self, e):
        return {**e, "added": "2026-01-01", "due": "2026-02-01"}

    def test_a_windows_match_is_judged_not_turned_into_a_lead(self):
        inv = w.collect(Reg(apps=[("Google Chrome", "100.0.0.1")]))
        for e in (self.full(entry("Google", "Chromium V8", [rng("google/chrome", "157.0.0.0")])),
                  self.full(entry("Microsoft", "Defender", [rng("microsoft/malware_protection_engine", "1.1.26040.8")]))):
            m = cli.candidate(e, inv)
            self.assertIsNotNone(m)
            self.assertNotEqual(e.get("matchBasis"), "lead")
            self.assertEqual(cli.impact(e, {**inv, "hash": "h"}, m[1], m[2])["versionCheck"]["verdict"], "in-range")

    def test_a_bound_for_another_build_does_not_clear_this_one(self):
        e = entry(ranges=[rng("microsoft/windows_10_22h2", "10.0.19044.3324")])
        self.assertEqual(w.check(e, w.collect(Reg(build="19045", ubr=2)))["verdict"], "undetermined")

    def test_every_copy_and_every_named_program_is_judged(self):
        inv = w.collect(Reg(apps=[("Google Chrome", "90.0.0.1"), ("Google Chrome", "158.0.0.1")]))
        self.assertEqual(w.check(entry("Google", "Chrome", [rng("google/chrome", "156.0.0.0", start_including="150.0.0.0")]), inv)["verdict"], "outside-range")
        self.assertEqual(w.check(entry("Google", "Chrome", [rng("google/chrome", "159.0.0.0", start_including="150.0.0.0")]), inv)["verdict"], "in-range")
        inv = w.collect(Reg(apps=[("Google Chrome", "158.0.0.1"), ("Mozilla Thunderbird (x64 en-US)", "102.1.0")]))
        e = entry("Google", "Chromium", [rng("google/chrome", "116.0.0.0"), rng("mozilla/thunderbird", "102.15.1")])
        self.assertEqual(w.check(e, inv)["verdict"], "in-range")

    def test_a_program_without_a_version_is_undetermined(self):
        inv = w.collect(Reg(apps=[("WinRAR", "")]))
        self.assertEqual(w.check(entry("RARLAB", "WinRAR", [rng("rarlab/winrar", "7.12")]), inv)["verdict"], "undetermined")

    def test_office(self):
        inv = w.collect(Reg(apps=[("Microsoft Office Professional Plus 2016", "16.0.4266.1001")]))
        self.assertIn("microsoft office", inv["packages"])
        e = {"cve": "x", "vendor": "Microsoft", "product": "Office", "ranges": [rng("microsoft/office", "16.0.1000.1")], "affected": ["microsoft/office", "microsoft/365_apps"]}
        self.assertEqual(w.check(e, inv)["verdict"], "undetermined")

    def test_microsoft_is_never_ruled_out_unplaced(self):
        inv = w.collect(Reg())
        for product in ("SMBv1", "MSHTML", "DWM Core Library", "HTTP.sys", "Netlogon"):
            self.assertTrue(w.parts({"cve": "x", "vendor": "Microsoft", "product": product}, inv), product)
        for product in ("SharePoint Server", "Active Directory", "Visual Studio", "Office"):
            e = {"cve": "x", "vendor": "Microsoft", "product": product}
            self.assertTrue(cli.candidate(dict(e), inv) or cli.not_checked(e, inv), product)

    def test_a_name_match_never_clears(self):
        inv = w.collect(Reg(apps=[("Microsoft Visual Studio 2019 Tools for Unity", "4.0.0")]))
        e = entry("Microsoft", ".NET Framework", [rng("microsoft/visual_studio_2019", "16.9", start_including="16.0")])
        self.assertNotEqual(w.check(e, inv)["verdict"], "outside-range")
        inv = w.collect(Reg(apps=[("Adobe Reader XI", "11.0.05"), ("Foxit Reader", "12.1.0")]))
        self.assertEqual(w.check(entry("Adobe", "Reader", [rng("adobe/reader", "11.0.8")]), inv)["verdict"], "in-range")

    def test_an_installed_product_without_a_range_keeps_it_open(self):
        inv = w.collect(Reg(apps=[("Google Chrome", "158.0.0.1"), ("Mozilla Thunderbird", "102.1.0")]))
        e = entry("Google", "Chromium", [rng("google/chrome", "116.0.0.0")])
        e["affected"].append("mozilla/thunderbird")
        self.assertEqual(w.check(e, inv)["verdict"], "undetermined")

    def test_name_rules_judge_every_copy_and_do_not_clear(self):
        inv = {**w.collect(Reg(apps=[("TeamViewer", "11.0.1"), ("TeamViewer", "15.0.1")])), "hash": "h"}
        for end, want in (("15.8", "in-range"), ("15.0", "undetermined")):
            e = self.full(entry("TeamViewer", "TeamViewer", [rng("teamviewer/teamviewer_desktop", end, start_including="15.0" if end == "15.8" else "14.0")]))
            m = cli.candidate(e, inv)
            self.assertEqual(cli.impact(e, inv, m[1], m[2])["versionCheck"]["verdict"], want, end)

    def test_programs_read_in_part_are_no_inventory(self):
        class Refused(Reg):
            def subkeys(self, hive, path):
                raise PermissionError("denied")
        self.assertEqual(w.collect(Refused()), {})

    def test_no_program_list_is_no_inventory(self):
        r = Reg()
        r.keys = []
        self.assertEqual(w.collect(r), {})

    def test_report_and_exposed_stop_on_windows(self):
        for argv in (["--report"], ["--discover", "--report"], ["recent", "--exposed"], ["--cve", "CVE-2026-0001", "--fail-on", "exposed"], ["project", ".", "--report"]):
            err = io.StringIO()
            with mock.patch.object(sys, "argv", ["lattice-scan", *argv]), mock.patch.object(sys, "platform", "win32"), redirect_stderr(err), self.assertRaises(SystemExit) as e:
                cli._main()
            self.assertEqual(e.exception.code, 3, argv)


class Wired(unittest.TestCase):
    def test_the_matcher_and_the_impact_use_it(self):
        inv = w.collect(Reg(ubr=7000))
        e = {**entry(ranges=[W11]), "added": "2026-01-01", "due": "2026-02-01"}
        self.assertIsNotNone(cli.candidate(e, inv))
        self.assertEqual(cli.impact(e, {**inv, "hash": "h"}, ["x"], [])["versionCheck"]["verdict"], "in-range")


if __name__ == "__main__":
    unittest.main()
