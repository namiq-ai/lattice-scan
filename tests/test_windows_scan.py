# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Reading and judging a Windows PC from an invented registry."""
import sys, unittest
from pathlib import Path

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
        for i, (name, version) in enumerate(apps):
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


class Wired(unittest.TestCase):
    def test_the_matcher_and_the_impact_use_it(self):
        inv = w.collect(Reg(ubr=7000))
        e = {**entry(ranges=[W11]), "added": "2026-01-01", "due": "2026-02-01"}
        self.assertIsNotNone(cli.candidate(e, inv))
        self.assertEqual(cli.impact(e, {**inv, "hash": "h"}, ["x"], [])["versionCheck"]["verdict"], "in-range")


if __name__ == "__main__":
    unittest.main()
