# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""posture and score on a Mac, from invented outputs."""
import os, plistlib, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import mac_posture as mp, score  # noqa: E402

DAY = "2026-12-02"
NETSTAT = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.22                   *.*                    LISTEN
tcp46      0      0  *.5900                 *.*                    LISTEN
tcp4       0      0  127.0.0.1.631          *.*                    LISTEN
tcp6       0      0  ::1.631                *.*                    LISTEN
tcp4       0      0  192.0.2.10.50000       198.51.100.7.443       ESTABLISHED
"""
GOOD = {"netstat": "tcp4 0 0 127.0.0.1.631 *.* LISTEN\n", "spctl": "assessments enabled\n", "csrutil": "System Integrity Protection status: enabled.\n",
        "socketfilterfw": "Firewall is enabled. (State = 1)\n", "fdesetup": "FileVault is On.\n"}


def runner(out, rc=0):
    def run(cmd, timeout=30):
        assert cmd[0].startswith("/usr/"), cmd
        return rc, out.get(os.path.basename(cmd[0]), "")
    return run


def tree(version="27.2.1", login=None):
    t = tempfile.TemporaryDirectory()
    v = Path(t.name, "System/Library/CoreServices/SystemVersion.plist")
    v.parent.mkdir(parents=True)
    v.write_bytes(plistlib.dumps({"ProductVersion": version, "ProductName": "macOS"}))
    p = Path(t.name, mp.LOGIN_WINDOW.lstrip("/"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(plistlib.dumps({"autoLoginUser": login} if login else {}))
    return t


class Release(unittest.TestCase):
    def test_behind_supported_and_old(self):
        self.assertTrue(mp.release("27.2", DAY)["behind"])
        r = mp.release("26.7.3", DAY)
        self.assertEqual((r["behind"], r["supported"]), (False, True))
        self.assertIn("does not show it is up to date", r["lines"][0])
        self.assertIsNone(mp.release("14.8.9", DAY)["supported"])
        self.assertIs(mp.release("13.7.8", DAY)["supported"], False)
        self.assertIs(mp.release("12.7.6", DAY)["supported"], False)
        self.assertIsNone(mp.release("29.0", DAY)["supported"])
        late = mp.release("27.2.1", "2027-06-01")
        self.assertEqual((late["behind"], late["supported"]), (None, None))
        self.assertIsNone(mp.release("", DAY)["behind"])


class Posture(unittest.TestCase):
    def test_listeners(self):
        rows = mp.parse_netstat(NETSTAT)
        self.assertEqual({(r["port"], r["bind"]) for r in rows}, {(22, "all interfaces"), (5900, "all interfaces"), (631, "loopback only")})

    def test_a_well_set_mac(self):
        with tree() as d:
            p = mp.collect(runner(GOOD), d, DAY, admin=lambda: False)
        c = {x["key"]: x for x in score.macos(p)[0]}
        self.assertEqual([k for k, x in c.items() if x["state"] not in ("pass", "unbuilt")], [])
        self.assertIn("FILEVAULT  on", mp.render(p))

    def test_everything_off(self):
        out = {"netstat": NETSTAT, "spctl": "assessments disabled\n", "csrutil": "System Integrity Protection status: disabled.\n",
               "socketfilterfw": "Firewall is disabled. (State = 0)\n", "fdesetup": "FileVault is Off.\n"}
        with tree("13.7.8", "someone") as d:
            p = mp.collect(runner(out), d, DAY, admin=lambda: True)
        checks, caps = score.macos(p)
        self.assertEqual([x["key"] for x in checks if x["got"]], ["startup"])   # nothing was added to start by itself on this invented Mac
        self.assertEqual(caps[0][0], 50)

    def test_nothing_readable_earns_nothing(self):
        with tree("27.2.1") as d:
            os.remove(Path(d, mp.LOGIN_WINDOW.lstrip("/")))
            p = mp.collect(runner({}, -1), d, DAY, admin=lambda: None)
        c = {x["key"]: x for x in score.macos(p)[0]}
        for k in ("gatekeeper", "sip", "firewall", "remote", "ports", "filevault", "autologin", "admin"):
            self.assertEqual(c[k]["state"], "unknown", k)
        self.assertIn("LISTENING TCP PORTS  not read", mp.render(p))

    def test_a_custom_sip_configuration_is_not_on(self):
        with tree() as d:
            p = mp.collect(runner({**GOOD, "csrutil": "System Integrity Protection status: unknown (Custom Configuration).\n"}), d, DAY, admin=lambda: False)
        self.assertIsNone(p["sip"])


class Reviewed(unittest.TestCase):
    def test_remote_login_on_one_address_is_on(self):
        out = {**GOOD, "netstat": "tcp4 0 0 192.0.2.10.22 *.* LISTEN\n"}
        with tree() as d:
            p = mp.collect(runner(out), d, DAY, admin=lambda: False)
        self.assertEqual({x["key"]: x for x in score.macos(p)[0]}["remote"]["state"], "fail")
        self.assertTrue(any("Remote Login" in o["text"] for o in p["observations"]))

    def test_versions_that_cannot_be_current(self):
        self.assertIsNone(mp.release("14.8.9", DAY)["behind"])
        r = mp.release("10.16", DAY)
        self.assertEqual((r["behind"], r["supported"]), (None, None))
        with tree("13.7.8") as d:
            o = [x for x in mp.collect(runner(GOOD), d, DAY, admin=lambda: False)["observations"] if x["topic"] == "updates"]
        self.assertEqual(o[0]["next"], "Move to a newer macOS.")

    def test_unfinished_encryption_is_not_on(self):
        for text in ("FileVault is On.\nEncryption in progress: Percent completed = 3\n", "FileVault is On, but needs to be restarted to finish.\n",
                     "FileVault is Off.\nDeferred enablement appears to be active.\n"):
            self.assertIsNone(mp.disk_encryption(runner({"fdesetup": text})), text)

    def test_unread_ports_are_not_a_snapshot_of_none(self):
        from lattice_scan import snapshot
        with tree() as d:
            p = mp.collect(runner({}, -1), d, DAY, admin=lambda: False)
        self.assertIsNone(snapshot.build(DAY, "t", "x", p, {})["listeners"])


if __name__ == "__main__":
    unittest.main()
