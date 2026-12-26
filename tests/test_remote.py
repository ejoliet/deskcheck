"""No real tunnel, audit, key, subscription or phone required."""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from deskcheck import __main__ as cli
from deskcheck import notify, share, watch
from deskcheck.probes import Unavailable

BANNER = b"""
| Your protected quick Tunnel has been created! Visit it at ... |
| https://demo-test.trycloudflare.com       |
| Authentication: One-Time PIN (using Cloudflare Access)    |
| Allowed recipients: 1 address                 |
"""


class RemoteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)

    def cli(self, *args):
        output = io.StringIO()
        with (
            patch("sys.argv", ["deskcheck", "--state-dir", str(self.folder), *args]),
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            code = cli.main()
        return code, output.getvalue()

    def test_bad_options_are_rejected_before_audit(self):
        for args in (
            ["--tunnel"],
            ["--email", "a@example.com"],
            ["--ntfy"],
            ["watch", "--demo"],
            ["watch", "--interval", "0"],
            ["--serve", "--minutes", "61"],
            ["--serve", "--tunnel"],
            ["--tunnel", "--email", "*@example.org"],
        ):
            with self.subTest(args=args), self.assertRaises(SystemExit) as err:
                self.cli(*args)
            self.assertEqual(err.exception.code, 2)

    def test_one_exact_email(self):
        self.assertTrue(share.valid_email("my.name+alerts@example.org"))
        for value in (
            "",
            "*@example.com",
            "a@b.org,b@c.org",
            "a@b.org\n",
            "--a@b.com",
            "a@.org",
            "a@example.org *",
        ):
            self.assertFalse(share.valid_email(value))

    def test_demo_terminal(self):
        code, out = self.cli("--demo", "--terminal")
        self.assertEqual(code, 0)
        for text in ("84/100", "Recent scores", "Fix:", "Verify:", "FILE-AWS"):
            self.assertIn(text, out)
        self.assertLess(out.index("[FAIL"), out.index("[REVIEW"))

    def test_only_current_report_shared(self):
        with patch.object(share, "sharing") as session:
            self.cli("--demo", "--serve")
        rendered = session.call_args.args[0]
        self.assertEqual(rendered.count('"date":'), 1)
        self.assertEqual((self.folder / "example" / "report.html").read_text().count('"date":'), 8)

    def test_listener_is_private_and_scoped(self):
        out = io.StringIO()
        with (
            redirect_stdout(out),
            share.sharing("only this", self.folder, SimpleNamespace(tunnel=False, minutes=1)),
        ):
            url = urlsplit(out.getvalue().splitlines()[-1])
            self.assertEqual(url.hostname, "127.0.0.1")
            for route in ("/", "/history.json", "/../", "/ntfy-topic", url.path):
                conn = HTTPConnection(url.hostname, url.port, timeout=3)
                conn.request("GET", route)
                res = conn.getresponse()
                body = res.read()
                conn.close()
                if route == url.path:
                    self.assertEqual(res.status, 200)
                    self.assertIn("no-store", res.headers["Cache-Control"])
                    self.assertEqual(body, b"only this")
                else:
                    self.assertEqual(res.status, 404)
                    self.assertNotIn(b"only this", body)
        with self.assertRaises(OSError):
            HTTPConnection(url.hostname, url.port, timeout=1).connect()

    @patch("socket.getfqdn", side_effect=AssertionError("loopback needs no DNS lookup"))
    def test_auto_close(self, _lookup):
        with share.sharing("snapshot", self.folder, SimpleNamespace(tunnel=False, minutes=0)) as done:
            self.assertTrue(done.wait(2))

    def test_only_confirmed_protected_banner(self):
        for data in (
            BANNER,
            b"",
            BANNER.replace(b"1 address", b"2 addresses"),
            BANNER.replace(b"One-Time PIN", b"none"),
            BANNER.replace(b"protected ", b""),
            BANNER.replace(b".com ", b".com.example.org "),
        ):
            r, w = os.pipe()
            with os.fdopen(r, "rb") as stream:
                os.write(w, data)
                os.close(w)
                if data == BANNER:
                    self.assertEqual(share.protected_url(stream), "https://demo-test.trycloudflare.com")
                else:
                    with self.assertRaises(ValueError):
                        share.protected_url(stream)

    def test_tunnel_invocation_and_cleanup(self):
        fake = self.folder / "fake"
        fake.write_text("#!/bin/sh\ncat <<'EOF'\n" + BANNER.decode() + "\nEOF\nexec sleep 10\n")
        fake.chmod(0o700)
        with (
            patch.object(share, "prepare", return_value=fake),
            patch.dict(os.environ, {"TUNNEL_TOKEN": "unused"}),
        ):
            with share.tunnel(self.folder, "http://127.0.0.1:8888", "me@example.org", False) as (
                url,
                child,
            ):
                self.assertEqual(child.args[-2:], ["--allowed-mail", "me@example.org"])
                self.assertIn("--no-autoupdate", child.args)
                config = Path(child.args[child.args.index("--config") + 1])
                self.assertEqual(config.read_text().strip(), "{}")
                self.assertIsNone(child.poll())
            self.assertIsNotNone(child.poll())
            self.assertFalse(config.exists())

    def test_reject_tampered_asset(self):
        for name in share.ASSETS:
            with self.assertRaises(ValueError):
                share.verify(name, b"wrong")
        with self.assertRaises(ValueError):
            share.prepare(self.folder, self.folder, False)

    def test_phone_topic_and_permissions(self):
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("sys.stdout.isatty", return_value=True),
            patch("builtins.input", return_value=""),
            patch("builtins.print"),
        ):
            topic = notify.setup(self.folder)
        self.assertRegex(topic, r"^deskcheck-[0-9a-f]{32}$")
        self.assertEqual(notify.setup(self.folder), topic)
        path = self.folder / "ntfy-topic"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            notify.setup(self.folder)
        path.unlink()
        path.symlink_to("other")
        with self.assertRaises(ValueError):
            notify.setup(self.folder)

    def test_generic_alerts_rate_limit_and_delivery_errors(self):
        with (
            patch.object(notify, "HTTPSConnection") as client,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()) as err,
        ):
            conn = client.return_value
            conn.getresponse.return_value.status = 200
            alerts = notify.Alerts("synthetic")
            alerts.emit("listener", "secret local details")
            alerts.emit("listener", "another")
            self.assertEqual(conn.request.call_count, 1)
            self.assertEqual(conn.request.call_args.args[2], notify.LABELS["listener"].encode())
            conn.request.side_effect = OSError("sensitive")
            alerts.emit("login")
            self.assertIn("failed", err.getvalue())
            self.assertNotIn("sensitive", err.getvalue())
            notify.Alerts().emit("keys")
            self.assertEqual(conn.request.call_count, 2)

    def test_watch_does_not_require_an_audit(self):
        with (
            patch.object(cli.os, "geteuid", return_value=501),
            patch.object(cli, "audit") as audit,
            patch.object(watch, "run") as run,
        ):
            self.assertEqual(self.cli("watch")[0], 0)
        audit.assert_not_called()
        run.assert_called_once_with(cli.sys.platform == "darwin", None, 15)

    def test_changes_only(self):
        alerts = Mock()
        state = watch.Changes(False, self.folder, alerts)
        baseline = dict(listeners={22}, admins={"old"}, keys="abc", firewall=True)
        state.checks = {key: lambda k=key: baseline[k] for key in baseline}
        state.poll()
        state.poll()
        alerts.emit.assert_not_called()
        baseline.update(listeners={22, 3389, 8000}, admins={"old", "new"}, keys="def", firewall=False)
        state.poll()
        state.poll()
        self.assertEqual(
            [c.args[0] for c in alerts.emit.call_args_list],
            ["desktop", "listener", "admins", "keys", "firewall"],
        )
        state.checks["listeners"] = Mock(side_effect=Unavailable)
        state.poll()
        state.poll()
        self.assertEqual(alerts.emit.call_count, 6)

    def test_ssh_records(self):
        alerts = Mock()
        events = watch.Logins(alerts)
        events.record(b"bad", 0)
        events.record(b'{"MESSAGE":"Failed password for user"}', 0)
        for t in range(61, 65):
            events.record(b'{"MESSAGE":"Failed password for user"}', t)
        alerts.emit.assert_not_called()
        events.record(b'{"eventMessage":"Failed password for user"}', 65)
        alerts.emit.assert_called_once_with("burst")
        events.record(b'{"eventMessage":"Accepted publickey for user"}', 66)
        alerts.emit.assert_called_with("login")

    def test_platform_sockets(self):
        linux = """LISTEN 0 10 127.0.0.2:100 *:*
LISTEN 0 10 [::1]:101 *:*
LISTEN 0 10 192.0.2.20:5000 *:*
LISTEN 0 10 *:22 *:*
LISTEN 0 10 [::]:443 *:*"""
        mac = """tcp4 0 0 127.0.0.1.100 *.* LISTEN
tcp6 0 0 ::1.101 *.* LISTEN
tcp4 0 0 *.5000 *.* LISTEN
tcp6 0 0 *.22 *.* LISTEN
tcp4 0 0 192.0.2.20.443 *.* LISTEN"""
        with patch.object(watch, "command", side_effect=[linux, mac]):
            for platform in (False, True):
                self.assertEqual(watch.listeners(platform), {22, 443, 5000})

    def test_keys(self):
        self.assertEqual(watch.keys(self.folder), "absent")
        ssh = self.folder / ".ssh"
        ssh.mkdir()
        path = ssh / "authorized_keys"
        path.write_text("sample")
        value = watch.keys(self.folder)
        path.write_text("other")
        self.assertNotEqual(value, watch.keys(self.folder))
        path.unlink()
        path.symlink_to("other")
        with self.assertRaises(Unavailable):
            watch.keys(self.folder)
