# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""The score: unread earns nothing, unbuilt checks give no label, caps hold, and it never reads as proof."""
import sys, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import cli, score as s  # noqa: E402

GOOD_WIN = {"updateStatus": {"behind": False, "support": "ok"}, "restartPending": False, "antivirus": [{"name": "A", "state": "on", "outOfDate": False}],
            "firewall": {"managers": [{"enabled": True}] * 3}, "remoteDesktop": False, "ports": [], "portsRead": True, "smb1": 0}


def run(post, findings=(), fn=s.windows):
    a, ac = s.exploited(None if findings is None else list(findings))
    b, bc = fn(post)
    return s.total(a + b, ac + bc)


def finding(verdict, overdue=False, cve="CVE-2026-0001"):
    return {"cve": cve, "verdict": verdict, "overdue": overdue}


class Model(unittest.TestCase):
    def test_the_areas_add_to_100_on_every_system(self):
        self.assertEqual(sum(p for _, _, p in s.AREAS), 100)
        for checks, _ in (s.windows({}), s.linux({}, None), s.other_system("macOS")):
            got = {}
            for c in checks:
                got[c["area"]] = got.get(c["area"], 0) + c["points"]
            self.assertEqual(got, {a: p for a, _, p in s.AREAS if a != "exploited"})

    def test_nothing_read_earns_nothing_from_posture(self):
        r = run({}, findings=None)
        self.assertEqual([c for c in r["checks"] if c["got"] and c["key"] != "restart"], [])
        self.assertEqual(r["label"], "")
        self.assertGreater(r["upTo"], r["score"])

    def test_an_unbuilt_check_means_no_label(self):
        r = run(GOOD_WIN)
        self.assertFalse(r["complete"])
        self.assertEqual(r["label"], "")
        self.assertIn("PARTIAL SCORE", s.render(r))
        self.assertIn("No good or bad label", s.render(r))

    def test_findings_take_points(self):
        self.assertEqual(s.exploited([finding("in-range"), finding("undetermined"), finding("outside-range"), finding("lead")])[0][0]["got"], 12)
        self.assertEqual(s.exploited([finding("in-range")] * 5)[0][0]["got"], 0)
        self.assertEqual(s.exploited(None)[0][0]["state"], "unknown")

    def test_caps(self):
        behind = {**GOOD_WIN, "updateStatus": {"behind": True, "support": None}}
        r = run(behind)
        self.assertEqual(r["score"], 50)
        self.assertIn("current", [c["key"] for c in r["checks"] if c["state"] == "fail"])
        self.assertIn("Windows Update", r["actions"][0]["action"])
        self.assertEqual(run({**GOOD_WIN, "antivirus": [{"name": "A", "state": "off", "outOfDate": False}]})["score"], 40)
        self.assertLessEqual(run(GOOD_WIN, [finding("in-range", True)])["score"], 60)
        self.assertEqual(run({**GOOD_WIN, "antivirus": None})["caps"], [])

    def test_never_worded_as_safe(self):
        for r in (run(GOOD_WIN), run({}, None), run({}, [], lambda p: s.linux(p, None))):
            text = s.render(r).lower()
            self.assertNotRegex(text, r"\b(safe|secure)\b")
            self.assertIn("not proof", text)

    def test_linux_readings(self):
        post = {"firewall": {"managers": [{"name": "ufw", "enabled": False}]}, "ssh": {"installed": True, "settings": {"passwordauthentication": "yes", "permitrootlogin": "yes"}},
                "ports": [{"proto": "tcp", "port": 6379, "bind": "all interfaces", "process": "x", "exe": "/opt/x", "package": None, "where": ""}], "packageManager": "dpkg", "published": []}
        c = {x["key"]: x for x in s.linux(post, True)[0]}
        for k in ("restart", "firewall", "remote", "ports", "listeners", "rootlogin"):
            self.assertEqual(c[k]["state"], "fail", k)
        hidden = {**post, "ports": [{"proto": "tcp", "port": 8080, "bind": "all interfaces"}]}
        self.assertEqual({x["key"]: x for x in s.linux(hidden, None)[0]}["listeners"]["state"], "unknown")


class Findings(unittest.TestCase):
    def test_rows_and_records_become_findings(self):
        row = lambda cve, result: [cve, "yes", "-", "-", "-", "-", "x", result, "y"]   # noqa: E731
        known = {"CVE-1": {"status": "open", "impact": {"due": "2000-01-01", "versionCheck": {"verdict": "in-range"}}}, "CVE-3": {"status": "fixed"}}
        with mock.patch.object(cli, "state", return_value=known):
            got, unchecked = cli.score_findings([row("CVE-1", "CANDIDATE"), row("CVE-2", "CANDIDATE"), row("CVE-3", "RECORDED"), row("CVE-4", "FIXED"), row("CVE-5", "NOT CHECKED"), row("CVE-6", "unmatch")])
        self.assertEqual(got, [{"cve": "CVE-1", "verdict": "in-range", "overdue": True}, {"cve": "CVE-2", "verdict": "undetermined", "overdue": False}])
        self.assertEqual(unchecked, 1)


if __name__ == "__main__":
    unittest.main()
