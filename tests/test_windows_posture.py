# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""posture on a Windows PC, from an invented registry and invented netstat output (RFC 5737 addresses)."""
import ntpath, sys, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import snapshot, windows_posture as wp  # noqa: E402

NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:3389           0.0.0.0:0              ABHOEREN        900
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       901
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    192.0.2.10:50000       198.51.100.7:443       ESTABLISHED     902
  UDP    0.0.0.0:5353           *:*                                    903
"""
TASKS = '"svchost.exe","900","Services","0","10,000 K"\n"System","4","Services","0","100 K"\n'


class Reg:
    def __init__(self, values):
        self.v = values

    def value(self, hive, path, name):
        return self.v.get((path, name))

    def exists(self, hive, path):
        return False

    def values(self, hive, path):
        return [(n, v) for (p, n), v in self.v.items() if p == path]

    def subkeys(self, hive, path):
        return sorted({p[len(path) + 1:].split("\\")[0] for p, _ in self.v if p.startswith(path + "\\")})


def fw(state):
    return {(f"{wp.FIREWALL}\\{key}", "EnableFirewall"): state for _, key, _ in wp.PROFILES}


def policy(name, state):
    return {(f"{wp.FIREWALL_POLICY}\\{name}", "EnableFirewall"): state}


def runner(calls, ok=True):
    def run(cmd, timeout=60):
        calls.append(cmd)
        if not ok:
            return -1, ""
        return (0, NETSTAT) if cmd[0].endswith("netstat.exe") else (0, TASKS)
    return run


class Posture(unittest.TestCase):
    def test_listeners_remote_desktop_and_firewall(self):
        calls = []
        d = wp.collect(Reg({**fw(0), (wp.TS, "fDenyTSConnections"): 0, (wp.TS + r"\WinStations\RDP-Tcp", "UserAuthentication"): 0}), runner(calls))
        self.assertEqual({(p["port"], p["bind"]) for p in d["ports"]}, {(3389, "all interfaces"), (5432, "loopback only"), (445, "all interfaces"), (5353, "all interfaces")})
        topics = {o["topic"] for o in d["observations"] if o["level"] == "attention"}
        self.assertLessEqual({"firewall", "remote desktop", "ports"}, topics)
        self.assertTrue(all(o["next"] for o in d["observations"]))
        self.assertTrue(all(ntpath.isabs(c[0]) and "System32" in c[0] for c in calls), calls)
        self.assertIn("svchost.exe", wp.render(d))
        self.assertTrue(snapshot.build("2026-01-01", "t", "posture", d, {})["listeners"])

    def test_nothing_readable_is_no_all_clear(self):
        d = wp.collect(Reg({}), runner([], ok=False))
        text = wp.render(d)
        self.assertIn("LISTENING PORTS  not read", text)
        self.assertIn("public network: not read", text)
        self.assertIn("REMOTE DESKTOP  not read", text)
        for what in ("listening ports", "Remote Desktop", "real-time", "firewall setting"):
            self.assertTrue(any(what in u for u in d["unreadable"]), what)

    def test_private_network_policy_under_either_name(self):
        for name in ("PrivateProfile", "StandardProfile"):
            d = wp.collect(Reg({**fw(1), **policy(name, 0)}), runner([]))
            self.assertEqual([m["enabled"] for m in d["firewall"]["managers"]], [True, False, True], name)

    def test_no_sockets_parsed_and_no_smb_setting_are_not_read(self):
        d = wp.collect(Reg(fw(1)), lambda cmd, timeout=60: (0, "something else"))
        self.assertFalse(d["portsRead"])
        self.assertTrue(any("SMB 1" in u for u in d["unreadable"]))

    def test_group_policy_wins(self):
        values = {**fw(1), (f"{wp.FIREWALL_POLICY}\\PublicProfile", "EnableFirewall"): 0}
        d = wp.collect(Reg(values), runner([]))
        self.assertEqual([m["enabled"] for m in d["firewall"]["managers"]], [True, True, False])


if __name__ == "__main__":
    unittest.main()
