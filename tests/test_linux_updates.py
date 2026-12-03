# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Release support, waiting security updates, automatic updates and access control on an invented Linux tree."""
import os, sys, tempfile, time, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import linux_updates as u, posture, score  # noqa: E402

TABLE = "version,codename,series,created,release,eol,eol-server,eol-esm\n26.04 LTS,R,resolute,2025-10-09,2026-04-23,2031-05-29,2031-05-29,2036-04-23\n20.04 LTS,F,focal,2019-10-17,2020-04-23,2025-05-29,2025-05-29,2030-04-23\n25.10,Q,questing,2025-04-17,2025-10-09,2026-07-09\n"
DEBIAN = "version,codename,series,created,release,eol,eol-lts\n12,B,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-06-30\n11,B,bullseye,2019-07-06,2021-08-14,2024-08-14,2026-08-31\n"
SIM = "Inst libx [1.0] (1.1 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [arm64])\nInst liby [1.0] (1.1 Debian-Security:13/stable-security [arm64])\nInst libz [1.0] (1.1 Ubuntu:26.04/resolute-updates [arm64])\n"
DAY = "2026-12-02"
DONE = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
SECURITY = "/var/lib/apt/lists/security.ubuntu.com_ubuntu_dists_resolute-security_InRelease"


@unittest.skipIf(sys.platform == "win32", "reads a Linux tree")
class Linux(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.d = Path(self.t.name)
        self.sim, self.rc, self.timer, self.arch = DONE, 0, "enabled\n", "amd64"
        self.auto = 'APT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::Update-Package-Lists "1";\nUnattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";\n'
        self.release_conf = ""
        self.policy, self.newer = {}, set()
        self.write("/etc/os-release", 'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\nPRETTY_NAME="Ubuntu 26.04"\n')
        self.write("/usr/share/distro-info/ubuntu.csv", TABLE)
        self.write("/usr/share/distro-info/debian.csv", DEBIAN)
        self.write("/var/lib/dpkg/status", "")
        self.write(SECURITY, "")

    def write(self, path, text):
        p = self.d / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def host(self):
        def run(cmd, timeout=30):
            if cmd[0] == "apt-get":
                return self.rc, self.sim
            if cmd[0] == "apt-config":
                return 0, self.release_conf if cmd[-1] == "APT::Default-Release" else self.auto
            if cmd[0] == "apt-cache":
                return 0, self.policy.get(cmd[-1], "")
            if cmd[:2] == ["dpkg", "--compare-versions"]:
                return (0 if cmd[2] in self.newer else 1), ""
            if cmd[0] == "dpkg":
                return 0, self.arch
            return 0, self.timer
        return posture.Host(str(self.d), 1000, run)

    def release(self, ident, version, today=DAY):
        self.write("/etc/os-release", f'ID={ident}\nVERSION_ID="{version}"\n')
        return u.release(self.host(), today)["supported"]

    def test_release_support(self):
        self.assertIs(self.release("ubuntu", "26.04"), True)
        self.assertIs(self.release("ubuntu", "25.10"), False)
        self.assertIsNone(self.release("ubuntu", "20.04"))          # extended support needs Pro: not established
        self.assertIs(self.release("debian", "12"), True)
        self.assertIs(self.release("debian", "11"), False)
        self.assertIsNone(self.release("ubuntu", "99.04"))
        self.assertIsNone(self.release("fedora", "43"))

    def test_waiting_security_updates_are_counted(self):
        self.sim = SIM + "Inst plain [1] (2 Ubuntu:26.04/resolute-updates [arm64]) [lib-security:arm64 ]\n"
        p = u.pending(self.host(), time.time())
        self.assertEqual((p["security"], p["names"]), (2, ["libx", "liby"]))

    def test_none_is_believed_only_when_everything_supports_it(self):
        now = time.time()
        self.assertEqual(u.pending(self.host(), now)["security"], 0)
        self.assertIsNone(u.pending(self.host(), now + 30 * 86400)["security"])
        for supported in (False, None):
            self.assertIsNone(u.pending(self.host(), now, supported)["security"])
        for sim in ("0 upgraded, 0 newly installed, 0 to remove and 9 not upgraded.\n", "Inst a [1] (3 Ubuntu:26.04/resolute-updates [arm64])\n" + DONE,
                    "Inst a [1] (3 Debian:13.2/stable [arm64])\n" + DONE, "no summary\n"):
            self.sim = sim
            self.assertIsNone(u.pending(self.host(), now)["security"], sim)
        self.sim = "Inst z [1] (3 ZeroTier:1/trusty [arm64])\n" + DONE
        self.assertEqual(u.pending(self.host(), now)["security"], 0)
        self.sim = DONE
        self.release_conf = 'APT::Default-Release "resolute";\n'
        self.assertIsNone(u.pending(self.host(), now)["security"])
        self.release_conf = ""
        self.write("/etc/apt/preferences.d/x", "Package: *\nPin: release a=resolute-security\nPin-Priority: -1\n")
        self.assertIsNone(u.pending(self.host(), now)["security"])
        os.remove(self.d / "etc/apt/preferences.d/x")
        self.write("/etc/apt/preferences.d/ubuntu-pro-esm-infra", "Package: *\nPin: release o=UbuntuESM\nPin-Priority: 510\n")
        self.assertEqual(u.pending(self.host(), now)["security"], 0)
        self.sim, self.rc = "", 100
        self.assertIsNone(u.pending(self.host(), now)["security"])
        self.rc, self.sim = 0, DONE
        os.remove(self.d / SECURITY.lstrip("/"))
        self.write("/var/lib/apt/lists/download.example.org_repositories_security:_x_InRelease", "")
        self.assertIsNone(u.pending(self.host(), now)["security"])

    def phasing(self, held=1, security="1.0-1"):
        self.sim = f"The following upgrades have been deferred due to phasing:\n  libp\nThe following packages will be upgraded:\n0 upgraded, 0 newly installed, 0 to remove and {held} not upgraded.\n"
        row = lambda v, suite: f"        500 http://archive.example.org/ubuntu {suite}/main arm64 Packages\n"   # noqa: E731
        self.policy["libp"] = ("libp:\n  Installed: 1.0-1\n  Candidate: 2.0\n  Version table:\n     2.0 500 (phased 10%)\n" + row("2.0", "resolute-updates")
                               + (f"     {security} 500\n" + row(security, "resolute-security") if security != "1.0-1" else "")
                               + " *** 1.0-1 500\n" + row("1.0-1", "resolute") + "        100 /var/lib/dpkg/status\n")

    def test_a_phased_upgrade_does_not_hide_the_rest(self):
        now = time.time()
        self.phasing()
        p = u.pending(self.host(), now)
        self.assertEqual((p["security"], p["phased"]), (0, 1), p)
        self.phasing(security="1.5")
        self.newer = {"1.5"}
        self.assertEqual(u.pending(self.host(), now)["names"], ["libp"])      # a security version behind a phased one is waiting
        self.newer = set()
        self.assertEqual(u.pending(self.host(), now)["security"], 0)
        self.phasing(held=2)
        self.assertIsNone(u.pending(self.host(), now)["security"])            # something else is held back too
        self.phasing()
        self.policy["libp"] = ""
        self.assertIsNone(u.pending(self.host(), now)["security"])            # its sources could not be read
        self.phasing()
        self.write("/etc/os-release", 'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=resolute\n')
        self.assertIsNone(u.pending(self.host(), now)["security"])            # phasing is accepted for Ubuntu only

    def test_a_high_pin_or_an_old_security_list_is_not_proof(self):
        now = time.time()
        self.write("/etc/apt/preferences.d/mine", "Package: *\nPin: release a=resolute\nPin-Priority: 990\n")
        self.assertIsNone(u.pending(self.host(), now)["security"])
        os.remove(self.d / "etc/apt/preferences.d/mine")
        self.write("/etc/apt/preferences.d/ubuntu-pro-esm-apps", "Package: *\nPin: release o=UbuntuESMApps\nPin-Priority: 510\n")
        self.assertEqual(u.pending(self.host(), now)["security"], 0)
        self.write("/var/lib/apt/periodic/update-success-stamp", "")
        os.utime(self.d / SECURITY.lstrip("/"), (now - 200 * 86400,) * 2)
        self.assertIn("security list itself", u.pending(self.host(), now)["why"])

    def test_other_containers(self):
        self.write("/sys/module/apparmor/parameters/enabled", "Y\n")
        self.write("/run/systemd/container", "lxc\n")
        self.assertIsNone(u.access_control(self.host())[0])

    def test_a_time_in_the_future_is_not_fresh(self):
        os.utime(self.d / SECURITY.lstrip("/"), (4e9 * 3, 4e9 * 3))
        self.assertIsNone(u.lists_age(self.host(), time.time()))

    def test_debian_long_term_support_depends_on_the_architecture(self):
        self.assertIs(self.release("debian", "12"), True)
        self.arch = "s390x"
        self.assertIsNone(self.release("debian", "12"))

    def test_automatic_updates(self):
        good = self.auto
        self.assertIs(u.automatic(self.host()), False)                # the program is not installed
        self.write("/usr/bin/unattended-upgrade", "")
        self.assertIs(u.automatic(self.host()), True)
        for conf, want in ((good + 'APT::Periodic::Enable "0";\n', False), (good.replace("-security", ""), False), (good + 'Unattended-Upgrade::Package-Blacklist:: ".*";\n', False),
                           ('APT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::Update-Package-Lists "1";\n', None), ('APT::Periodic::Unattended-Upgrade "0";\n', False)):
            self.auto = conf
            self.assertIs(u.automatic(self.host()), want, conf)
        pro = good.replace('"${distro_id}:${distro_codename}-security"', '"${distro_id}ESM:${distro_codename}-infra-security"')
        for conf in (pro, good.replace('"${distro_id}:${distro_codename}-security"', '"Example:stable-security"')):
            self.auto = conf
            self.assertIs(u.automatic(self.host()), False, conf)
        self.auto = good.replace('"${distro_id}:${distro_codename}-security"', '"origin=Debian,codename=${distro_codename}-security,label=Debian-Security"')
        self.assertIs(u.automatic(self.host()), True)
        self.auto = good
        for supported in (False, None):
            self.assertIsNone(u.automatic(self.host(), supported))
        for state, want in (("masked\n", False), ("", None)):
            self.timer = state
            self.assertIs(u.automatic(self.host()), want)

    def test_a_container_is_not_judged_by_the_host_kernel(self):
        self.write("/sys/module/apparmor/parameters/enabled", "Y\n")
        self.write("/.dockerenv", "")
        self.assertIsNone(u.access_control(self.host())[0])

    def test_access_control(self):
        self.assertIsNone(u.access_control(self.host())[0])
        self.write("/sys/module/apparmor/parameters/enabled", "N\n")
        self.assertIs(u.access_control(self.host())[0], False)
        self.write("/sys/module/apparmor/parameters/enabled", "Y\n")
        self.assertIs(u.access_control(self.host())[0], True)

    def test_posture_and_score(self):
        self.sim = SIM
        d = posture.collect(base=str(self.d), euid=1000, runner=self.host().run, updates=True)
        self.assertTrue(any(o["topic"] == "updates" for o in d["observations"]))
        self.assertIn("pending security updates: 2", posture.render(d))
        checks, caps = score.linux(d, False)
        c = {x["key"]: x for x in checks}
        self.assertEqual((c["support"]["state"], c["current"]["state"]), ("pass", "fail"))
        self.assertEqual(caps[0][0], 50)
        self.assertNotIn("updates", posture.collect(base=str(self.d), euid=1000, runner=self.host().run))


class Unread(unittest.TestCase):
    def test_nothing_read_earns_nothing(self):
        c = {x["key"]: x for x in score.linux({}, None)[0]}
        self.assertEqual({c[k]["state"] for k in ("support", "current", "autoupdates", "mac")}, {"unknown"})

    def test_without_apt_the_apt_checks_are_not_built(self):
        c = {x["key"]: x for x in score.linux({"updates": {"manager": None, "release": {"supported": None}, "accessControl": True, "accessControlNote": "x"}}, None, False)[0]}
        self.assertEqual((c["current"]["state"], c["autoupdates"]["state"], c["mac"]["state"]), ("unbuilt", "unbuilt", "pass"))


if __name__ == "__main__":
    unittest.main()
