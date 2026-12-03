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


@unittest.skipIf(sys.platform == "win32", "reads a Linux tree")
class Linux(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.d = Path(self.t.name)
        self.sim, self.rc, self.auto, self.timer = "", 0, 'APT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::Update-Package-Lists "1";\n', "enabled\n"
        self.write("/etc/os-release", 'ID=ubuntu\nVERSION_ID="26.04"\nPRETTY_NAME="Ubuntu 26.04"\n')
        self.write("/usr/share/distro-info/ubuntu.csv", TABLE)
        self.write("/usr/share/distro-info/debian.csv", DEBIAN)
        self.write("/var/lib/dpkg/status", "")
        self.write("/var/lib/apt/lists/x_resolute-security_InRelease", "")

    def write(self, path, text):
        p = self.d / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def host(self):
        def run(cmd, timeout=30):
            if cmd[0] == "apt-get":
                return self.rc, self.sim
            if cmd[0] == "apt-config":
                return 0, self.auto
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
        self.sim = SIM
        p = u.pending(self.host(), time.time())
        self.assertEqual((p["security"], p["names"]), (2, ["libx", "liby"]))

    def test_none_is_believed_only_with_fresh_lists_a_security_source_and_nothing_held(self):
        now = time.time()
        self.assertEqual(u.pending(self.host(), now)["security"], 0)
        self.assertIsNone(u.pending(self.host(), now + 30 * 86400)["security"])
        self.sim = "The following packages have been kept back:\n  libx\n"
        self.assertIsNone(u.pending(self.host(), now)["security"])
        self.sim, self.rc = "", 100
        self.assertIsNone(u.pending(self.host(), now)["security"])
        self.rc = 0
        os.remove(self.d / "var/lib/apt/lists/x_resolute-security_InRelease")
        self.write("/var/lib/apt/lists/x_resolute_InRelease", "")
        self.assertIsNone(u.pending(self.host(), now)["security"])

    def test_automatic_updates(self):
        self.assertIs(u.automatic(self.host()), False)                # the program is not installed
        self.write("/usr/bin/unattended-upgrade", "")
        self.assertIs(u.automatic(self.host()), True)
        self.timer = "masked\n"
        self.assertIs(u.automatic(self.host()), False)
        self.timer = ""
        self.assertIsNone(u.automatic(self.host()))
        self.timer, self.auto = "enabled\n", 'APT::Periodic::Unattended-Upgrade "0";\n'
        self.assertIs(u.automatic(self.host()), False)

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
