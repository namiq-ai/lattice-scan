# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NamiQ LLC
"""A system the host scan cannot read must stop with exit 3, never print 'ruled out' from an empty inventory."""
import io, os, sys, unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpfold  # noqa: E402,F401
from lattice_scan import cli  # noqa: E402


class Unsupported(unittest.TestCase):
    def stopped(self, platform):
        err = io.StringIO()
        env = {k: v for k, v in os.environ.items() if not k.endswith("_INVENTORY")}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(sys, "platform", platform), \
             mock.patch.object(cli, "run", lambda cmd: ""), redirect_stderr(err), self.assertRaises(SystemExit) as e:
            cli.inventory()
        return e.exception.code, err.getvalue()

    def test_linux_without_a_readable_package_database_stops(self):
        code, text = self.stopped("linux")
        self.assertEqual(code, 3)
        self.assertIn("would not mean safe", text)
        self.assertIn("dpkg, rpm and apk", text)

    def test_another_system_stops(self):
        code, text = self.stopped("freebsd14")
        self.assertEqual(code, 3)
        self.assertIn("freebsd14", text)


if __name__ == "__main__":
    unittest.main()
