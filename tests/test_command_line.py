# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""An option works before or after its command, or the run exits 2 and says so: none is dropped. And `score` passes on what it is asked for."""
import contextlib, io, json, os, sys, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402
from lattice_scan import cli, options, posture, score  # noqa: E402

VALUES = {"--cve": "CVE-2099-0001", "--cve-file": "ids.txt", "--max-items": "3", "--max-read": "7", "--also": "pkg", "--python-path": "d", "--format": "json",
          "--json": "out.json", "--fail-on": "candidate"}
NEEDS = {"resolve": ["CVE-2099-0001", "--status", "fixed"], "impact": ["CVE-2099-0001"], "add": ["--ref", "r", "--note", "n"], "report": ["finish"]}


def parse(argv):
    p, commands = cli.build_parser()
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            return p.parse_args(options.arrange(argv, p, commands)), ""
        except SystemExit as e:
            assert e.code == 2, e.code
            return None, err.getvalue()


class EveryPair(unittest.TestCase):
    def test_each_option_before_each_command_arrives_or_is_refused(self):
        top, commands = cli.build_parser()
        seen = 0
        for action in top._actions:
            if not action.option_strings or action.dest in ("help", "version") or action.dest == "c":
                continue
            flag = next(o for o in action.option_strings if o.startswith("--"))
            value = [VALUES[flag]] if action.nargs != 0 else []
            for name in commands:
                with self.subTest(option=flag, command=name):
                    seen += 1
                    a, said = parse([flag, *value, name, *NEEDS.get(name, [])])
                    if a is None:
                        self.assertTrue(flag in said or "invalid choice" in said, said)
                        continue
                    own = commands[name]._option_string_actions[flag]
                    want = own.const if own.nargs == 0 else int(value[0]) if own.type is int else value[0]
                    got = getattr(a, own.dest)
                    self.assertIn(want, got) if isinstance(got, list) else self.assertEqual(got, want)
        self.assertGreater(seen, 300)

    def test_before_and_after_give_the_same_reading(self):
        for argv in (["project", "--fail-on", "candidate"], ["posture", "--json", "o.json"], ["score", "--format", "json"], ["score", "--max-read", "9"], ["recent", "--deep"]):
            command, rest = argv[0], argv[1:]
            self.assertEqual(vars(parse(argv)[0]), vars(parse([*rest, command])[0]), argv)

    def test_values_written_on_both_sides_are_all_kept(self):
        self.assertEqual(parse(["--cve", "CVE-1", "project", "--cve", "CVE-2"])[0].cve, ["CVE-1", "CVE-2"])

    def test_a_refusal_says_where_the_option_belongs(self):
        for argv, words in ((["--fail-on", "candidate", "score"], "--min-score"), (["posture", "--python"], "score"), (["score", "--posture"], "already runs"),
                            (["posture", "score"], "already runs"), (["--min-score", "5"], "applies to: score"), (["--all", "recent"], "--discover --all"),
                            (["--cve", "x", "list"], "does not apply to `list`")):
            a, said = parse(argv)
            self.assertIsNone(a, argv)
            self.assertIn(words, said, argv)

    def test_a_file_named_score_is_a_value_not_the_command(self):
        self.assertEqual(parse(["posture", "--json", "score"])[0].json, "score")

    def test_options_this_run_would_not_act_on_are_said(self):
        for argv in (["--quick"], ["--also", "x", "--discover"], ["score", "--accept", "startup", "--deep"], ["score", "--yes"], ["score", "--min-score", "101"],
                     ["inventory", "--deep"]):
            self.assertTrue(cli.unusable(parse(argv)[0]), argv)
        for argv in (["--discover", "--all", "--quick"], ["score", "--accept", "startup", "--yes"], ["inventory", "--share", "--deep"], ["score", "--min-score", "0"]):
            self.assertEqual(cli.unusable(parse(argv)[0]), "", argv)

    def test_no_unusual_spelling_loses_an_option(self):
        for argv in (["--json", "--fail-on=candidate", "project"], ["--cve-file", "--fail-on=candidate", "project"], ["--fail-on", "candidate", "--", "project"],
                     ["--quiet=x", "--fail-on", "candidate", "project"], ["--zzz", "project"]):
            self.assertIsNone(parse(argv)[0], argv)
        for argv in (["-qq", "--fail-on", "candidate", "project"], ["--fail-on", "candidate", "-qq", "project"]):
            self.assertEqual(parse(argv)[0].fail_on, "candidate", argv)

    def test_shortened_options_of_a_command_mean_what_they_meant(self):
        for argv, key, want in ((["posture", "--de"], "posture_deep", True), (["score", "--de"], "details", True), (["score", "--no"], "no_distro", True),
                                (["recent", "--a"], "period", "all"), (["recent", "--no"], "no_critical", True), (["project", "--ke", "k"], "kev_catalogue", "k"),
                                (["enrich", "--cv=x"], "cve", ["x"]), (["inventory", "--no"], "no_feed", True)):
            a, said = parse(argv)
            self.assertIsNotNone(a, (argv, said))
            self.assertEqual(getattr(a, key), want, argv)

    def test_accept_refuses_what_it_would_not_do(self):
        for argv in (["score", "--accept", "startup", "--format", "json"], ["score", "--accept", "startup", "--min-score", "0"]):
            self.assertTrue(cli.unusable(parse(argv)[0]), argv)

    def test_help_starts_with_what_to_type(self):
        text = cli.build_parser()[0].format_help()
        self.assertLess(text.index("lattice-scan score"), text.index("--cve-file CVE_FILE", text.index("Start here:")))      # Python 3.9 heads the options differently


class Score(unittest.TestCase):
    def main(self, *argv, linux=None, rc=0):
        asked = {}

        def recent(a):
            asked.update(max_read=a.max_read, deep=a.deep, level=cli.scan_level())
            cli.RESULT["RESULT BY CVE"] = []
            return rc

        def collect(**kw):
            asked.update(posture=kw)
            return linux or {}
        out, err = io.StringIO(), io.StringIO()
        sys.argv = ["lattice-scan", *argv]
        with mock.patch.object(cli, "cmd_recent", recent), mock.patch.object(cli, "score_reread", return_value={}), mock.patch.object(cli, "score_stale", return_value=""), \
             mock.patch.object(posture, "collect", collect), mock.patch.object(posture, "render", return_value=""), mock.patch.object(cli, "linux_restart", return_value=(False, True)), \
             mock.patch.object(sys, "platform", "linux"), mock.patch.dict(os.environ, {"LATTICE_SCAN_LEVEL": "quick"}), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli._main()
        return code, out.getvalue(), err.getvalue(), asked

    def test_deep_and_the_read_cap_reach_the_scan_and_the_posture(self):
        _, _, _, asked = self.main("score", "--deep", "--max-read", "50")
        self.assertEqual((asked["max_read"], asked["deep"], asked["level"], asked["posture"]["deep"]), (50, True, "deep", True))
        self.assertFalse(self.main("score")[3]["posture"]["deep"])

    def test_min_score_sets_the_exit_code_and_an_unfinished_scan_stays_3(self):
        code, _, err, _ = self.main("score", "--min-score", "100")
        self.assertEqual(code, 1)
        self.assertIn("under --min-score 100", err)
        self.assertEqual(self.main("score", "--min-score", "0")[0], 0)
        self.assertEqual(self.main("score", "--min-score", "100", rc=3)[0], 3)

    def test_the_run_report_never_says_whether_the_score_was_under_the_threshold(self):
        said = []

        def recent(a):
            cli.RESULT["RESULT BY CVE"], cli.LOOKUPS = [], 1
            return 0
        before = cli.LOOKUPS
        try:
            for argv in (["score"], ["score", "--min-score", "100"]):
                sys.argv = ["lattice-scan", *argv]
                with mock.patch.object(cli, "cmd_recent", recent), mock.patch.object(cli, "score_reread", return_value={}), mock.patch.object(cli, "score_stale", return_value=""), \
                     mock.patch.object(posture, "collect", return_value={}), mock.patch.object(posture, "render", return_value=""), mock.patch.object(cli, "linux_restart", return_value=(False, True)), \
                     mock.patch.object(sys, "platform", "linux"), mock.patch.object(cli, "report_run", lambda c, rc: said.append(rc)), \
                     contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    cli.main()
        finally:
            cli.LOOKUPS = before
        self.assertEqual(said, [0, 0])

    def test_json_file_is_written_beside_the_console_report(self):
        path = Path(tmpfold.mkdtemp()) / "r.json"
        _, out, _, _ = self.main("score", "--json", str(path))
        self.assertIn("SCORE", out)
        d = json.loads(path.read_text())
        self.assertEqual((d["schema"], d["level"]), ("lattice-scan-score/1", {"inventory": "quick", "posture": "quick"}))

    def test_a_preload_entry_is_named_for_review_and_takes_no_points(self):
        clean = {"hardening": {"signals": [], "signalsNotRead": []}, "localSecrets": []}
        loud = {**clean, "hardening": {"signals": [{"code": "persist.ld-preload", "text": "/etc/ld.so.preload lists 1 library", "next": "n"}], "signalsNotRead": []}}
        first, second = json.loads(self.main("score", "--format", "json", linux=clean)[1]), json.loads(self.main("score", "--format", "json", linux=loud)[1])
        self.assertEqual(first["score"], second["score"])
        self.assertEqual([r["code"] for r in second["review"]], ["persist.ld-preload"])
        self.assertIn("/etc/ld.so.preload", self.main("score", linux=loud)[1])


class Signals(unittest.TestCase):
    def test_nothing_read_is_never_an_empty_all_clear(self):
        found, missed = score.signals("linux", None)
        self.assertEqual(found, [])
        self.assertTrue(missed)
        text = score.render(score.with_review(score.total(*score.linux({}, None)), found, missed))
        self.assertIn("not read for this list", text)

    def test_what_was_found_stays_when_another_part_failed(self):
        found, missed = score.signals("linux", {"observations": [{"code": "secret.local", "text": "t"}], "localSecrets": [], "ssh": {"unread": ["/etc/ssh/sshd_config"]}})
        self.assertEqual([f["code"] for f in found], ["secret.local"])
        self.assertIn("some SSH settings", missed)
        self.assertIn("running programs and persistence points", missed)

    def test_other_systems_show_no_list_rather_than_an_empty_one(self):
        r = score.with_review(score.total(*score.windows({})), *score.signals("win32", {}))
        self.assertNotIn("SIGNALS TO REVIEW", score.render(r))

    def test_a_signal_removes_the_good_label(self):
        r = score.with_review({"label": "good"}, [{"text": "x"}], [])
        self.assertEqual(r["label"], "")

    def test_the_posture_readings_reach_the_list(self):
        root = Path(tmpfold.mkdtemp())
        (root / "etc").mkdir()
        (root / "etc" / "ld.so.preload").write_text("/opt/example/lib.so\n")
        (root / "etc" / "passwd").write_text("root:x:0:0::/root:/bin/sh\nother:x:0:0::/home/other:/bin/sh\n")
        d = posture.collect(base=str(root), euid=1000, runner=lambda cmd, timeout=30: (-1, ""), updates=True)
        codes = [s["code"] for s in d["hardening"]["signals"]]
        self.assertEqual(codes, ["persist.ld-preload", "persist.extra-uid0"])
        self.assertIn("the search for setuid files", d["hardening"]["signalsNotRead"])


if __name__ == "__main__":
    unittest.main()
