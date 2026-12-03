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
            "firewall": {"managers": [{"enabled": True}] * 3}, "remoteDesktop": False, "ports": [], "portsRead": True, "smb1": 0,
            "uac": True, "administrator": False, "startup": [], "strangers": []}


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
        self.assertEqual([c for c in r["checks"] if c["got"]], [])
        self.assertEqual(r["label"], "")
        self.assertGreater(r["upTo"], r["score"])

    def test_a_complete_reading_gets_a_label_only_when_the_unread_could_not_change_it(self):
        self.assertEqual((run(GOOD_WIN)["score"], run(GOOD_WIN)["label"]), (100, "good"))
        r = run({**GOOD_WIN, "uac": None, "startup": None, "strangers": None, "smb1": None, "administrator": None, "remoteDesktop": None})
        self.assertEqual(r["label"], "")
        self.assertIn("No label", s.render(r))

    def test_an_unbuilt_check_means_no_label(self):
        r = run({}, fn=lambda p: s.linux(p, None, False))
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

    def test_an_ended_release_earns_no_current_points(self):
        c = {x["key"]: x for x in s.windows({**GOOD_WIN, "updateStatus": {"behind": False, "support": "ended"}})[0]}
        self.assertEqual((c["current"]["state"], c["support"]["state"]), ("unknown", "fail"))

    def test_never_worded_as_safe(self):
        for r in (run(GOOD_WIN), run({}, None), run({}, [], lambda p: s.linux(p, None))):
            text = s.render(r).lower()
            self.assertNotRegex(text, r"\b(safe|secure)\b")
            self.assertIn("not proof", text)

    def test_linux_readings(self):
        post = {"firewall": {"managers": [{"name": "ufw", "enabled": False}]}, "ssh": {"installed": True, "settings": {"passwordauthentication": "yes", "permitrootlogin": "yes"}, "setExplicitly": ["passwordauthentication", "permitrootlogin"]},
                "ports": [{"proto": "tcp", "port": 6379, "bind": "all interfaces", "process": "x", "exe": "/opt/x", "package": None, "where": ""}], "packageManager": "dpkg", "published": []}
        c = {x["key"]: x for x in s.linux(post, True)[0]}
        for k in ("restart", "firewall", "remote", "ports", "listeners", "rootlogin"):
            self.assertEqual(c[k]["state"], "fail", k)
        hidden = {**post, "ports": [{"proto": "tcp", "port": 8080, "bind": "all interfaces"}]}
        self.assertEqual({x["key"]: x for x in s.linux(hidden, None)[0]}["listeners"]["state"], "unknown")


class Findings(unittest.TestCase):
    KNOWN = {"CVE-1": {"status": "open", "kind": "kev", "due": "2000-01-01", "impact": {"versionCheck": {"verdict": "in-range"}}},
             "CVE-2": {"status": "verified", "kind": "kev", "impact": {"versionCheck": {"verdict": "outside-range"}}},
             "CVE-3": {"status": "fixed", "kind": "kev", "impact": {}},
             "CVE-4": {"status": "open", "kind": "kev", "impact": {"versionCheck": {"verdict": "outside-range"}}},
             "CVE-5": {"status": "open", "kind": "kev", "installed": [], "impact": {"installed": ["kernel 6.1"], "versionCheck": {"verdict": "in-range"}}}}

    def test_every_open_or_verified_record_counts(self):
        with mock.patch.object(cli, "state", return_value=self.KNOWN):
            got, _, _ = cli.score_findings([])
        self.assertEqual({f["cve"]: f["verdict"] for f in got}, {"CVE-1": "in-range", "CVE-2": "in-range", "CVE-4": "undetermined", "CVE-5": "undetermined"})
        self.assertTrue([f for f in got if f["cve"] == "CVE-1"][0]["overdue"])

    def test_this_runs_reading_wins_and_rows_count_what_was_not_compared(self):
        row = lambda cve, result, why="y": [cve, "yes", "-", "-", "-", "-", "x", result, why]   # noqa: E731
        with mock.patch.object(cli, "state", return_value={"CVE-1": self.KNOWN["CVE-1"]}):
            got, unchecked, unread = cli.score_findings([row("CVE-8", "NOT CHECKED"), row("CVE-9", "skipped", "may match; not read: over --max-read 20")],
                                                        {"CVE-1": {"versionCheck": {"verdict": "outside-range"}}})
        self.assertEqual((got[0]["verdict"], unchecked, unread), ("outside-range", 1, 1))


class ReadAgain(unittest.TestCase):
    ROW = staticmethod(lambda cve, result, why="y": [cve, "yes", "-", "-", "-", "-", "x", result, why])

    def record(self, *names):
        return {"installed": [f"{n} 1.0" for n in names], "versionCheck": {"verdict": "outside-range"}}

    def judged(self, before, after):
        known = {"CVE-1": {"status": "open", "kind": "kev", "impact": after}}
        log = [{"event": "found", "ref": "CVE-1", "impact": before}, {"event": "impact", "ref": "CVE-1", "impact": after}]
        with mock.patch.object(cli, "state", return_value=known), mock.patch.object(cli, "events", return_value=log):
            return cli.score_findings([], {"CVE-1": after})[0][0]["verdict"]

    def test_a_reading_that_covers_less_than_the_record_does_not_clear_it(self):
        self.assertEqual(self.judged(self.record("a", "b"), self.record("a", "b")), "outside-range")
        self.assertEqual(self.judged(self.record("a", "a (image x)"), self.record("a")), "undetermined")

    def test_every_way_an_entry_is_written_is_keyed_without_its_version(self):
        names = lambda *e: cli.installed_names({"installed": list(e)})   # noqa: E731
        self.assertEqual(names("foo 1.0 (image a:1)"), names("foo (image a:1) 2.0"))
        self.assertNotEqual(names("foo 1.0 (image a:1)"), names("foo 1.0 (image b:1)"))
        self.assertEqual(len(names("snap firefox", "snap chromium 2", "container image redis", "container image nginx", "hardware A B", "hardware A C")), 6)
        self.assertEqual(names("kernel 6.1", "bar 1:2.0", "bar"), {"kernel", "bar"})

    def test_open_findings_are_read_again_within_the_cap(self):
        import argparse
        known = {c: {"status": s_, "kind": "kev"} for c, s_ in (("CVE-1", "open"), ("CVE-2", "open"), ("CVE-3", "verified"), ("CVE-4", "open"))}
        asked = []

        def run(a):
            asked.extend(a.cve)
            cli.RESULT["impacts"] = {c: {"installed": []} for c in a.cve}
            return 0
        args = argparse.Namespace(max_read=2)
        with mock.patch.object(cli, "state", return_value=known), mock.patch.object(cli, "cmd_run", side_effect=run), mock.patch.dict(cli.RESULT, {
                "RESULT BY CVE": [self.ROW("CVE-4", "RECORDED")], "impacts": {"CVE-4": {"installed": ["x 1"]}}, "feedAsOf": "d"}, clear=True):
            got = cli.score_reread(args)
            self.assertEqual((asked, sorted(got), cli.RESULT["feedAsOf"]), (["CVE-1"], ["CVE-1", "CVE-4"], "d"))
        asked.clear()
        with mock.patch.object(cli, "state", return_value=known), mock.patch.object(cli, "cmd_run", side_effect=run), mock.patch.dict(cli.RESULT, {
                "RESULT BY CVE": [self.ROW("CVE-1", "unmatch", "no match (not sent to Lattice)")]}, clear=True):
            cli.score_reread(argparse.Namespace(max_read=None))
        self.assertEqual(asked, ["CVE-2", "CVE-4"])
        with mock.patch.object(cli, "state", return_value=known), mock.patch.object(cli, "cmd_run", return_value=3), mock.patch.dict(cli.RESULT, {"RESULT BY CVE": []}, clear=True):
            self.assertEqual(cli.score_reread(argparse.Namespace(max_read=None)), {})      # a stopped second read clears nothing


class Reviewed(unittest.TestCase):
    def test_uncompared_unread_and_old_data_do_not_earn_full_points(self):
        c = s.exploited([], not_compared=1)[0][0]
        self.assertEqual((c["got"], c["pending"], c["state"]), (22, 3, "unknown"))
        for kw in ({"unread": 2}, {"stale": "saved data was used"}):
            c = s.exploited([], **kw)[0][0]
            self.assertEqual((c["got"], c["pending"]), (0, 25), kw)

    def test_unread_ssh_settings_earn_nothing(self):
        for ssh in ({"installed": True, "settings": {}, "unread": ["/etc/ssh/sshd_config"]},
                    {"installed": True, "settings": {"passwordauthentication": "no", "permitrootlogin": "no"}, "unread": ["/etc/ssh/sshd_config.d/x.conf"]},
                    {"installed": True, "settings": {"passwordauthentication": "no", "permitrootlogin": "no"}, "loosened": ["passwordauthentication", "permitrootlogin"]}):
            c = {x["key"]: x for x in s.linux({"ssh": ssh}, None)[0]}
            self.assertEqual((c["remote"]["state"], c["rootlogin"]["state"]), ("unknown", "unknown"), ssh)

    @unittest.skipIf(sys.platform == "win32", "reads Linux files and permissions")
    def test_ssh_files_are_read_with_tabs_match_blocks_and_blocked_files(self):
        import os, tempfile
        from lattice_scan import posture
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/etc/ssh")
            Path(f"{d}/etc/ssh/sshd_config").write_text("PermitRootLogin\tyes\nPasswordAuthentication=no\nMatch Address 0.0.0.0/0\n  PasswordAuthentication yes\n")
            out = posture.sshd_config(posture.Host(d, 1000, lambda *a, **k: (1, "")))
            self.assertEqual((out["settings"]["permitrootlogin"], out["settings"]["passwordauthentication"], out["loosened"]), ("yes", "no", ["passwordauthentication"]))
            if os.geteuid() != 0:
                os.chmod(f"{d}/etc/ssh/sshd_config", 0)
                out = posture.sshd_config(posture.Host(d, 1000, lambda *a, **k: (1, "")))
                self.assertTrue(out["installed"] and out["unread"])

    def test_firewall_that_lets_everything_in_or_is_unproven(self):
        for managers, want in (([{"name": "ufw", "enabled": True, "defaultIncoming": "allow"}], False), ([{"name": "ufw", "enabled": True, "defaultIncoming": "deny"}], True),
                               ([{"name": "ufw", "enabled": False}, {"name": "nftables", "enabled": True}], None), ([{"name": "ufw", "enabled": True}], None), ([], None)):
            self.assertEqual(s.linux_firewall({"managers": managers}), want, managers)

    def test_udp_listeners_docker_and_restart(self):
        post = {"ports": [{"proto": "udp", "port": 1900, "bind": "all interfaces", "process": "x", "exe": "/x", "package": None, "where": ""}], "packageManager": "dpkg",
                "unreadable": ["ports published by containers (docker did not answer this user)"]}
        c = {x["key"]: x for x in s.linux(post, None)[0]}
        self.assertEqual((c["listeners"]["state"], c["ports"]["state"], c["restart"]["state"]), ("fail", "unknown", "unknown"))
        w = {x["key"]: x for x in s.windows({})[0]}
        self.assertEqual(w["restart"]["state"], "unknown")
        self.assertEqual(s.windows({"antivirus": [{"name": "A", "state": "unknown", "outOfDate": False}]})[1], [])

    def test_an_old_update_table_earns_no_current_points(self):
        from lattice_scan import windows_updates as wu
        for build, ubr in (("19045", 7846), ("26200", 9974)):
            st = wu.status({"version": f"10.0.{build}.{ubr}", "server": False, "edition": "Professional"}, "2027-08-01")
            self.assertIsNone(st["behind"])
        self.assertIsNone(wu.status({"version": "10.0.19045.7846", "server": False}, "2027-08-01")["support"])


class Rechecked(unittest.TestCase):
    def test_an_id_lattice_cannot_answer_for_is_not_clear(self):
        row = ["CVE-2026-0009", "no", "-", "-", "-", "-", "-", "unlisted", "not in the graph"]
        with mock.patch.object(cli, "state", return_value={}):
            self.assertEqual(cli.score_findings([row])[2], 1)

    def test_records_still_cap_when_the_scan_stops(self):
        c, caps = s.exploited([{"cve": "CVE-1", "verdict": "in-range", "overdue": True, "recorded": True}], stale="the scan did not finish")
        self.assertEqual((c[0]["got"], caps[0][0]), (0, 60))
        self.assertIn("recorded earlier, not rechecked", c[0]["why"])

    @unittest.skipIf(sys.platform == "win32", "reads Linux files and permissions")
    def test_ssh_includes_under_match_and_a_server_without_a_file(self):
        import os, tempfile
        from lattice_scan import posture
        host = lambda d: posture.Host(d, 1000, lambda *a, **k: (1, ""))   # noqa: E731
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/etc/ssh")
            os.makedirs(f"{d}/usr/sbin")
            Path(f"{d}/usr/sbin/sshd").write_text("")
            self.assertTrue(posture.sshd_config(host(d))["unread"])
            Path(f"{d}/etc/ssh/sshd_config").write_text("PasswordAuthentication no\nMatch all\n Include extra.conf\n")
            Path(f"{d}/etc/ssh/extra.conf").write_text("PasswordAuthentication yes\n")
            self.assertEqual(posture.sshd_config(host(d))["loosened"], ["passwordauthentication"])

    def test_loaded_rules_or_a_failed_docker_reading_are_not_judged(self):
        self.assertIsNone(s.linux_firewall({"managers": [{"name": "ufw", "enabled": False}], "iptables": {"rules": 5}}))
        self.assertEqual(s.risky_ports({"errors": ["published: OSError"]}, True)["state"], "unknown")


if __name__ == "__main__":
    unittest.main()
