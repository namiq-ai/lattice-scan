# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""Hardening readings and the record of what a person accepted."""
import os, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import hardening as h, score, windows as w, windows_posture as wp  # noqa: E402
from test_windows_posture import NETSTAT, Reg, fw  # noqa: E402

TASKS = '"javaw.exe","900","Services","0","1 K"\n"System","4","Services","0","1 K"\n"tailscaled.exe","903","Services","0","1 K"\n'
WHOAMI = '"BUILTIN\\Administrators","Alias","S-1-5-32-544","Group used for deny only"\n"Everyone","Well-known group","S-1-1-0",""\n'


def runner(whoami=(0, WHOAMI), network=(0, "Public\n")):
    def run(cmd, timeout=60):
        if cmd[0].endswith("whoami.exe"):
            return whoami
        if cmd[0].endswith("powershell.exe"):
            return network if "NetConnectionProfile" in cmd[-1] else (0, "Windows Defender|397568\n")
        return (0, NETSTAT) if cmd[0].endswith("netstat.exe") else (0, TASKS)
    return run


class Accepted(unittest.TestCase):
    def test_unreviewed_is_unread_new_is_lost_accepted_is_earned(self):
        self.assertEqual(h.reviewed(None, None), (None, []))
        self.assertEqual(h.reviewed([], None), (True, []))
        self.assertEqual(h.reviewed(["a"], None), (None, ["a"]))
        self.assertEqual(h.reviewed(["a"], {"a"}), (True, []))
        self.assertEqual(h.reviewed(["a", "b"], {"a"}), (False, ["b"]))

    def test_the_record(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(h.accepted(Path(d), "startup"))
            h.record(Path(d), "startup", ["a [1]"], lambda p, t: p.write_text(t))
            h.record(Path(d), "listeners", [], lambda p, t: p.write_text(t))
            self.assertEqual(h.accepted(Path(d), "startup"), {"a [1]"})
            (Path(d) / h.ACCEPTED).write_text("nonsense")
            self.assertIsNone(h.accepted(Path(d), "startup"))


class Rules(unittest.TestCase):
    def test_every_port_field_range_and_protocol(self):
        reg = Reg({(wp.FIREWALL_RULES, "a"): "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|LPort=8080|Name=A|",
                   (wp.FIREWALL_RULES, "b"): "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=445|Name=U|",
                   (wp.FIREWALL_RULES, "c"): "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort2_10=5000-5010|Name=R|"})
        rules = wp.allow_rules(reg)
        self.assertIn("(A)", wp.rules_for(rules, 3389, ""))
        self.assertIn("No local inbound allow rule", wp.rules_for(rules, 445, ""))
        self.assertIn("(R)", wp.rules_for(rules, 5005, ""))

    def test_the_two_run_views_and_startup_files_are_separate_items(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("one", "two"):
                Path(d, name).mkdir()
                Path(d, name, "a.bat").write_text("x")
            first = h.windows_startup(Reg({}), [("this user", f"{d}/one"), ("all users", f"{d}/two")])
            self.assertEqual(len(set(first)), 2)
            Path(d, "one", "a.bat").write_text("changed")
            self.assertNotEqual(first, h.windows_startup(Reg({}), [("this user", f"{d}/one"), ("all users", f"{d}/two")]))
        run = Reg({(path, "U"): "same" for _, path, _ in h.RUN_KEYS})
        items = h.windows_startup(run, [])
        self.assertEqual(len(items), len(set(items)))


class Windows(unittest.TestCase):
    def test_posture_reads_uac_admin_startup_strangers_networks_and_rules(self):
        run_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        reg = {**fw(1), (wp.UAC, "EnableLUA"): 0, (run_key, "Thing"): "C:\\x.exe",
               (wp.FIREWALL_RULES, "r1"): "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=445|Name=Share rule|"}
        d = wp.collect(Reg(reg), runner(), today="2026-12-02")
        self.assertEqual((d["uac"], d["administrator"], d["networks"]), (False, True, ["Public"]))
        self.assertEqual(len([e for e in d["startup"] if "Thing" in e]), 2)       # this invented registry answers HKLM and HKCU alike; each is its own item
        text = wp.render(d)
        self.assertIn("USER ACCOUNT CONTROL  off", text)
        self.assertIn("1 inbound allow rule(s) name it (Share rule)", text)

    def test_strangers_and_unread(self):
        ports = [{"proto": "tcp", "port": 8768, "bind": "all interfaces", "process": "javaw.exe"}, {"proto": "tcp", "port": 445, "bind": "all interfaces", "process": "System"},
                 {"proto": "udp", "port": 41641, "bind": "all interfaces", "process": "tailscaled.exe"}, {"proto": "udp", "port": 5353, "bind": "all interfaces", "process": "chrome.exe"},
                 {"proto": "tcp", "port": 8000, "bind": "loopback only", "process": "x.exe"}, {"proto": "tcp", "port": 50001, "bind": "all interfaces", "process": "y.exe"}]
        self.assertEqual(h.windows_listeners(ports, True), ["javaw.exe tcp/8768", "tailscaled.exe udp", "y.exe tcp (a temporary port)"])
        self.assertIsNone(h.windows_listeners(ports + [{"proto": "tcp", "port": 1, "bind": "all interfaces", "process": ""}], True))
        self.assertIsNone(h.windows_listeners([], False))
        d = wp.collect(Reg(fw(1)), runner((1, ""), (1, "")), today="2026-12-02")
        self.assertEqual((d["uac"], d["administrator"], d["networks"]), (None, None, None))


@unittest.skipIf(sys.platform == "win32", "reads a Linux tree")
class Unix(unittest.TestCase):
    def test_linux_startup_changes_are_new_items(self):
        none = (1, "no crontab for me")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "etc/systemd/system/mine.service")
            p.parent.mkdir(parents=True)
            p.write_text("a")
            first = h.linux_startup(d, "/home/me", [], none)
            p.write_text("b")
            self.assertNotEqual(first, h.linux_startup(d, "/home/me", [], none))
            self.assertIsNone(h.linux_startup(d, "/home/me", None, none))
            self.assertIsNone(h.linux_startup(d, "", [], none))
            self.assertIsNone(h.linux_startup(d, "/home/me", [], (1, "you are not allowed to use this program")))
            got = h.linux_startup(d, "/home/me", [], (0, "# c\n@reboot curl https://x/?token=SECRET123\n"))
            self.assertEqual(len(got), 2)
            self.assertNotIn("SECRET123", " ".join(got))

    def test_links_count_and_unreadable_files_cannot_be_accepted(self):
        none = (1, "no crontab for me")
        with tempfile.TemporaryDirectory() as d:
            real = Path(d, "opt/x.service")
            real.parent.mkdir(parents=True)
            real.write_text("a")
            link = Path(d, "etc/systemd/system/x.service")
            link.parent.mkdir(parents=True)
            link.symlink_to("/opt/x.service")
            Path(d, "etc/systemd/system/masked.service").symlink_to("/dev/null")
            got = h.linux_startup(d, "/home/me", [], none)
            self.assertEqual(len(got), 1)
            self.assertIn("-> /opt/x.service", got[0])
            if os.geteuid() != 0:
                os.chmod(real, 0)
                self.assertIsNone(h.linux_startup(d, "/home/me", [], none))

    def test_odd_names_closed_drop_ins_and_leftover_links(self):
        with tempfile.TemporaryDirectory() as d:
            job = Path(d, "etc/cron.d/job[1]")
            job.parent.mkdir(parents=True)
            job.write_text("x")
            gone = Path(d, "etc/systemd/system/gone.service")
            gone.parent.mkdir(parents=True)
            gone.symlink_to("/opt/none.service")
            got = h.linux_startup(d, "/home/me", ["/etc/cron.d/job[1]"], (1, "no crontab for me"))
            self.assertTrue(any("job[1]" in i for i in got) and any("[missing]" in i for i in got), got)
            closed = Path(d, "etc/systemd/system/a.service.d")
            closed.mkdir()
            if os.geteuid() != 0:
                os.chmod(closed, 0)
                try:
                    self.assertIsNone(h.linux_startup(d, "/home/me", [], (1, "no crontab for me")))
                finally:
                    os.chmod(closed, 0o700)

    def test_no_readable_process_is_not_all_owned(self):
        from lattice_scan import posture
        with tempfile.TemporaryDirectory() as d:
            db = Path(d, "var/lib/dpkg/info/base.list")
            db.parent.mkdir(parents=True)
            db.write_text("/usr/bin/true\n")
            out = posture.collect(base=d, euid=1000, runner=lambda c, timeout=30: (1, ""), updates=True)
            self.assertIsNone(out["hardening"]["unowned"])

    def test_what_will_be_accepted_is_in_the_posture_text(self):
        from lattice_scan import posture
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "etc/systemd/system/mine.service")
            p.parent.mkdir(parents=True)
            p.write_text("a")
            db = Path(d, "var/lib/dpkg/info/base.list")
            db.parent.mkdir(parents=True)
            db.write_text("/usr/bin/true\n")      # without a package database, cron files cannot be told apart and startup is "not read"
            Path(d, "etc/passwd").write_text("me:x:1000:1000::/home/me:/bin/sh\n")
            out = posture.collect(base=d, euid=1000, runner=lambda c, timeout=30: (1, "no crontab for me" if c[0] == "sh" else ""), updates=True)
            self.assertIn("/etc/systemd/system/mine.service", posture.render(out))

    def test_docker_group_and_unread_processes(self):
        self.assertTrue(h.docker_access((0, "me sudo docker"), False))
        self.assertFalse(h.docker_access((0, "me sudo"), False))
        self.assertIsNone(h.docker_access((0, "root"), True))
        c = {x["key"]: x for x in score.linux({"hardening": {"unowned": [], "processesUnread": 3}}, None)[0]}
        self.assertEqual(c["unowned"]["state"], "unknown")


if __name__ == "__main__":
    unittest.main()
