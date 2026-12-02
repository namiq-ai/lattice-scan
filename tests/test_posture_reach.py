# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""posture: what is reachable and what to do. ufw's default without root, ports containers publish, sensitive ports, next steps, and no ownership claims without a package database."""
import sys, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import posture, scan_record  # noqa: E402
from test_posture import Fake, HEAD, sock  # noqa: E402

PS = ("docker", "ps", "--format", "{{.Image}}\t{{.Ports}}")


def host(ufw=True, packaged=True):
    f = Fake()
    if ufw:
        f.file("/etc/ufw/ufw.conf", "ENABLED=yes\n")
        f.file("/etc/default/ufw", 'DEFAULT_INPUT_POLICY="DROP"\n')
    if packaged:
        f.owned("openssh-server", "/usr/sbin/sshd")
    return f


def texts(d, topic):
    return [o["text"] for o in d["observations"] if o["topic"] == topic]


class Parse(unittest.TestCase):
    def test_published_addresses(self):
        rows = posture.parse_published("db:1\t0.0.0.0:5432->5432/tcp, [::]:5432->5432/tcp\nweb:1\t127.0.0.1:8080->80/tcp, 443/tcp\nr:1\t:::7000-7001->7000-7001/udp\n")
        got = {(r["port"], r["proto"], r["loopbackOnly"]) for r in rows}
        self.assertEqual(got, {(5432, "tcp", False), (8080, "tcp", True), (7000, "udp", False), (7001, "udp", False)})


class Reach(unittest.TestCase):
    def test_ufw_default_is_read_without_root(self):
        d = host().collect()
        self.assertEqual([m for m in d["firewall"]["managers"] if m["name"] == "ufw"][0]["defaultIncoming"], "deny")

    def test_published_port_past_ufw_is_a_signal_and_loopback_is_not(self):
        d = host().collect(answers={PS: (0, "db:1\t0.0.0.0:5432->5432/tcp\n")})
        self.assertTrue(any("ufw rules usually do not block" in t for t in texts(d, "docker")))
        self.assertTrue(any("PostgreSQL" in t and "past ufw" in t for t in texts(d, "ports")))
        self.assertTrue(all(o.get("next") for o in d["observations"] if o["level"] == "attention"))
        quiet = host().collect(answers={PS: (0, "db:1\t127.0.0.1:5432->5432/tcp\n")})
        self.assertEqual(texts(quiet, "docker"), [])
        self.assertFalse(any("PostgreSQL" in t for t in texts(quiet, "ports")))

    def test_docker_that_refuses_is_listed_as_not_read(self):
        d = host().collect(answers={PS: (1, "")})
        self.assertTrue(any("published by containers" in u for u in d["unreadable"]))

    def test_sensitive_port_listening_is_its_own_signal(self):
        f = host(ufw=False)
        f.file("/proc/net/tcp", HEAD + sock("00000000:18EB", "00000000:0000", "0A", 900))   # 6379
        d = f.collect()
        self.assertTrue(any("Redis" in t for t in texts(d, "ports")))
        self.assertIn("next:", posture.render(d))

    def test_no_new_codes_and_the_report_record_keeps_its_shape(self):
        d = host().collect(answers={PS: (0, "db:1\t0.0.0.0:5432->5432/tcp\n")})
        self.assertEqual([o["code"] for o in d["observations"] if o["topic"] == "docker"], [""])
        block = scan_record.posture_block(d)
        scan_record._check_posture(block)
        self.assertEqual(set(block) - set(scan_record.POSTURE_FIELDS), set())


class NoPackageDatabase(unittest.TestCase):
    def test_nothing_is_flagged_for_belonging_to_no_package(self):
        f = host(ufw=False, packaged=False)
        f.proc(41, "/usr/bin/anything", "anything")
        old = posture.shutil.which
        posture.shutil.which = lambda c: None
        try:
            d = f.collect(deep=True)
        finally:
            posture.shutil.which = old
        self.assertEqual(d["packageManager"], "none found")
        self.assertEqual(d["processes"]["flagged"], [])
        self.assertTrue(any("which package owns" in u for u in d["unreadable"]))
        self.assertIn("package ownership not read", posture.render({**d, "services": {"available": True, "running": 0, "enabled": 0, "units": []}}))


if __name__ == "__main__":
    unittest.main()
