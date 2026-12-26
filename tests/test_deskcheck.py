"""All workstation tests use disposable fixtures or mocked commands."""

import base64
import hashlib
import json
import os
import re
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from deskcheck import __main__ as cli
from deskcheck import lynis, model, probes
from deskcheck.demo import examples
from deskcheck.report import render

REPORT = """lynis_version=3.1.6
lynis_tests_done=220
report_datetime_end=completed
warning[]=SCHD-7704|hidden-details|hidden-path|
suggestion[]=KRNL-6000|hidden-description|
suggestion[]=KRNL-6000|more hidden|
hardening_index=80
"""


def index(rows):
    return {row["id"]: row for row in rows}


class Sandbox(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)

    def write(self, name, value="", mode=0o600):
        path = self.home / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(value)
        path.chmod(mode)
        return path


class Integration(Sandbox):
    def fake(self, script):
        return self.write("lynis", "#!/bin/sh\nset -eu\n" + script, 0o700)

    def test_real_adapter_arguments_and_cleanup(self):
        script = (
            """test "$1" = audit && test "$2" = system || exit 4
test "$3" = --no-plugins || exit 5
while [ "$#" -gt 0 ]; do
  case "$1" in
    --report-file) shift; report="$1";;
    --logfile) shift; log="$1";;
    --profile) shift; grep -q 'skip-upgrade-test=yes' "$1" || exit 6;;
  esac
  shift
done
test -z "${DESKCHECK_FAKE_ENV:-}" || exit 7
echo "$PWD" > "$(dirname "$0")/pwd"
echo sensitive > "$log"
cat > "$report" <<'END'
"""
            + REPORT
            + "END\nexit 78\n"
        )
        with patch.dict(os.environ, {"DESKCHECK_FAKE_ENV": "private"}):
            engine, issues = lynis.run(10, self.fake(script))
        self.assertEqual(engine["index"], 80)
        self.assertEqual(len(issues), 2)
        self.assertFalse(Path((self.home / "pwd").read_text().strip()).exists())

    def test_lynis_nonzero(self):
        self.assertIn("status 8", lynis.run(2, self.fake("exit 8\n"))[0]["error"])

    def test_missing_binary(self):
        with patch("deskcheck.lynis.shutil.which", return_value=None):
            self.assertIsNone(lynis.run()[0]["index"])

    def test_timeout(self):
        self.assertIn("timed out", lynis.run(0.15, self.fake("sleep 12\n"))[0]["error"])

    def test_bad_report(self):
        for data in [
            "",
            REPORT[:-2] + "1\nhardening_index=71",
            REPORT.replace("=80", "=101"),
            REPORT.replace("220", "0"),
            REPORT.replace("report_datetime_end", "incomplete"),
        ]:
            with self.assertRaises(ValueError):
                lynis.parse(data)

    def test_redaction_and_grouping(self):
        engine, issues = lynis.parse(REPORT + "warning[]=</script>|hidden|no\n")
        rows = index(issues)
        self.assertEqual(engine["tests"], 220)
        self.assertEqual(rows["S-KRNL-6000"]["count"], 2)
        self.assertIn("W-OTHER", rows)
        self.assertNotIn("hidden", json.dumps(issues))
        self.assertTrue(all(row["weight"] == 0 for row in issues))

    def run_cli(self, *args):
        with (
            patch.object(
                cli.sys, "argv", ["deskcheck", "--state-dir", str(self.home / "state"), *args]
            ),
            patch.object(cli, "inspect_user", return_value=list(probes.credentials(self.home))),
            patch.object(cli.os, "geteuid", return_value=1001),
            patch.object(cli.lynis, "run", return_value=lynis.parse(REPORT)),
        ):
            return cli.main()

    def test_history_permissions_changes_and_partial_results(self):
        p = self.write(".aws/credentials", "never show this", 0o644)
        self.assertEqual(self.run_cli(), 0)
        p.chmod(0o600)
        self.assertEqual(self.run_cli(), 0)
        self.assertEqual(self.run_cli("--skip-lynis"), 2)
        folder = self.home / "state"
        data = next(folder.glob("history-*.json"))
        runs = cli.history(data)
        self.assertEqual([r["score"] for r in runs], [40, 90, None])
        self.assertTrue(datetime.fromisoformat(runs[0]["date"]).tzinfo)
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        for file in (folder / "report.html", data):
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("never show this", file.read_text())
            self.assertNotIn("hidden-path", file.read_text())
        with patch("deskcheck.__main__.inspect_user", side_effect=AssertionError):
            self.assertEqual(self.run_cli("--demo"), 0)
        self.assertEqual(len(cli.history(data)), 3)
        self.assertTrue((folder / "example/report.html").exists())

    def test_main_refuses_root(self):
        with (
            patch.object(cli.sys, "argv", ["deskcheck"]),
            patch.object(cli.os, "geteuid", return_value=0),
        ):
            self.assertEqual(cli.main(), 1)

    def test_history_limit(self):
        r = examples()[0]
        p = self.write("history", json.dumps({"schema": 1, "runs": [r] * 65}))
        self.assertEqual(len(cli.history(p)), 59)

    def test_bad_state(self):
        with self.assertRaises(ValueError):
            cli.private_dir(self.write("directory"))
        with self.assertRaises(ValueError):
            cli.history(self.write("corrupt", "oops"))
        self.home.chmod(0o755)
        with self.assertRaises(ValueError):
            cli.private_dir(self.home)

    def test_lock(self):
        with cli.locked(self.home), self.assertRaises(ValueError), cli.locked(self.home):
            self.fail("second writer")

    def test_html_escaping_and_content_security_policy(self):
        runs = examples()
        runs[-1]["rows"][0]["note"] = "</script><script>alert(3)</script>"
        html = render(runs)
        self.assertNotIn("<script>alert", html)
        js = html.split("<script>")[1].split("</script>")[0]
        self.assertIn("sha256-" + base64.b64encode(hashlib.sha256(js.encode()).digest()).decode(), html)
        self.assertIn("connect-src 'none'", html)
        self.assertNotIn("@@DATA", html)
        self.assertNotRegex(html, r'<(?:img|script|link)[^>]*(?:src|href)="https?://')


class Checks(Sandbox):
    def configs(self):
        return index(probes.tool_configs(self.home, False))

    def test_credential_modes_and_symlinks(self):
        p = self.write(".aws/credentials", "hidden")
        self.write(".kube/config", "hidden", 0o644)
        (self.home / ".netrc").symlink_to(p)
        with patch.object(probes, "read_file", side_effect=AssertionError):
            r = index(probes.credentials(self.home))
        self.assertEqual(r["FILE-AWS"]["status"], "pass")
        self.assertEqual(r["FILE-K8S"]["status"], "fail")
        self.assertEqual(r["FILE-NET"]["status"], "unknown")
        self.assertEqual(r["FILE-STR"]["status"], "na")
        self.assertNotIn("hidden", json.dumps(r))

    def test_fifo_and_large_config(self):
        os.mkfifo(self.home / ".npmrc")
        self.write(".gitconfig", "a" * 1048577)
        r = self.configs()
        self.assertEqual(r["NPM-01"]["status"], "unknown")
        self.assertEqual(r["GIT-02"]["status"], "unknown")

    def test_ssh_files(self):
        self.write(".ssh/unnamed.pub")
        self.write(".ssh/unnamed", "not read", 0o640)
        self.write(".ssh/config", "Host *\n ForwardAgent yes\n StrictHostKeyChecking off\n")
        r = index(probes.ssh(self.home))
        self.assertEqual(
            [r[f"SSH-0{i}"]["status"] for i in range(1, 5)], ["pass", "fail", "review", "review"]
        )
        self.assertNotIn("unnamed", json.dumps(r))

    def test_ssh_includes_are_not_followed(self):
        self.write(".ssh/config", "Include other\n")
        self.assertEqual(index(probes.ssh(self.home))["SSH-03"]["status"], "unknown")

    def test_dotfiles(self):
        self.write(".npmrc", "strict-ssl = false\nregistry=http://example.invalid\n")
        self.write(".gitconfig", "[http]\n sslVerify = no")
        self.write(".config/pip/pip.conf", "trusted-host = example.invalid")
        r = self.configs()
        for k in ["NPM-01", "NPM-02", "GIT-02"]:
            self.assertEqual(r[k]["status"], "fail")
        self.assertEqual(r["PIP-01"]["status"], "review")
        self.assertNotIn("example.invalid", json.dumps(r))

    def test_mcp_and_claude(self):
        self.write(
            ".cursor/mcp.json",
            json.dumps(
                {
                    "mcpServers": {
                        "private": {
                            "url": "http://example.invalid",
                            "command": "npx",
                            "args": ["sample@latest"],
                        }
                    }
                }
            ),
            0o666,
        )
        self.write(".claude/settings.json", '{"permissions":{"defaultMode":"bypassPermissions"}}')
        r = self.configs()
        self.assertEqual(r["AI-02"]["status"], "fail")
        self.assertEqual(r["MCP-01"]["status"], "fail")
        self.assertEqual(r["MCP-02"]["status"], "review")
        self.assertEqual(r["MCP-03"]["status"], "fail")
        self.assertNotIn("example.invalid", json.dumps(r))

    def test_malformed_json(self):
        self.write(".config/Code/User/mcp.json", "{//comments}")
        self.assertEqual(self.configs()["MCP-02"]["status"], "unknown")

    def test_pin_and_loopback(self):
        self.assertFalse(probes.unpinned({"command": "npx", "args": ["-y", "@scope/example@1.2.3"]}))
        self.assertFalse(probes.insecure_transport({"url": "http://[::1]"}))
        self.assertTrue(probes.insecure_transport({"url": "http://localhost.example.invalid"}))

    def test_codex(self):
        self.write(".codex/config.toml", 'sandbox_mode = "danger-full-access"')
        expected = "fail" if probes.tomllib else "unknown"
        self.assertEqual(self.configs()["AI-01"]["status"], expected)

    def test_chrome_manifest(self):
        path = ".config/chromium/Default/Extensions/" + ("a" * 32) + "/1.0/manifest.json"
        self.write(path, '{"host_permissions":["<all_urls>"]}')
        row = probes.browser(self.home, False)
        self.assertEqual(row["status"], "review")
        self.assertEqual(row["weight"], 0)

    def test_local_listeners(self):
        self.write("tcp", "local_address\n0: 0100007F:0BB8 x 0A\n1: 00000000:1F90 x 0A\n")
        self.write("tcp6", "local_address\n0: 00000000000000000000000000000000:1388 x 0A\n")
        self.assertEqual(probes.linux_listeners(self.home), {8080, 5000})
        with patch.object(probes, "command", return_value="n*:3000\nn127.0.0.1:5000\nn[::]:8080"):
            self.assertEqual(probes.mac_listeners(), {3000, 8080})

    def test_mac_controls(self):
        values = iter(
            [
                "FileVault is Off.",
                "System Integrity Protection status: enabled.",
                "assessments disabled",
                "Firewall is enabled. (State = 1)",
            ]
        )
        rows = list(probes.platform_rules(True, lambda *_: next(values)))
        self.assertEqual([r["status"] for r in rows], ["fail", "pass", "fail", "pass"])
        self.assertTrue(
            all(r["status"] == "unknown" for r in probes.platform_rules(True, lambda *_: ""))
        )

    def test_linux_controls(self):
        values = iter(
            ["active", 'APT::Periodic::Unattended-Upgrade "1";', "/dev/test", "lvm\ncrypt\npart\ndisk"]
        )
        with patch.object(
            probes,
            "firewall_config",
            return_value=probes.firewall_config(self.write("ufw", "ENABLED=no")),
        ):
            rows = index(probes.platform_rules(False, lambda *_: next(values)))
        self.assertEqual(rows["LNX-03"]["status"], "pass")
        self.assertEqual(rows["LNX-04"]["status"], "review")
        self.assertEqual(rows["LNX-02"]["status"], "pass")


class Scoring(unittest.TestCase):
    def test_coverage(self):
        rule = model.Rule("TEST", "local", "Example", "High", "", "", "")
        good, bad, unknown, na = (rule.result(s) for s in ["pass", "fail", "unknown", "na"])
        self.assertIsNone(model.scores([good, unknown], 80)["score"])
        self.assertIsNone(model.scores([na], 80)["score"])
        self.assertIsNone(model.scores([good], None)["score"])
        self.assertEqual(model.scores([good, bad, na], 80)["score"], 65)
        self.assertEqual(model.scores([good] * 3 + [unknown], 80)["score"], 78)

    def test_demo_trends_and_unique_ids(self):
        runs = examples()
        self.assertEqual(len(runs), 8)
        self.assertLess(runs[0]["score"], runs[-1]["score"])
        self.assertEqual(len(index(runs[-1]["rows"])), len(runs[-1]["rows"]))
        self.assertTrue(re.fullmatch("[0-9a-f]{20}", cli.partition()))
