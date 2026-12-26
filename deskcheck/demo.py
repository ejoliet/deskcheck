"""Repeatable synthetic data. No host probes or actual credentials."""

import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import lynis
from .model import snapshot
from .probes import browser, credentials, network, platform_rules, ssh, tool_configs


def examples():
    def fake(*cmd):
        return {
            "/usr/bin/fdesetup": "FileVault is On.",
            "/usr/bin/csrutil": "System Integrity Protection status: enabled.",
            "/usr/sbin/spctl": "assessments enabled",
            "/usr/libexec/ApplicationFirewall/socketfilterfw": "Firewall is enabled.",
        }[cmd[0]]

    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        for name, text in {
            ".aws/credentials": "",
            ".config/gh/hosts.yml": "",
            ".kube/config": "",
            ".config/stripe/config.toml": "",
            ".wrangler/config/default.toml": "",
            ".docker/config.json": "",
            ".ssh/config": "Host *\n  ForwardAgent yes\n",
            ".ssh/id_example": "",
            ".npmrc": "strict-ssl=true",
            ".gitconfig": "[http]\n  sslVerify = true",
            ".claude/settings.json": "{}",
            ".cursor/mcp.json": '{"mcpServers":{"example":{"command":"npx","args":["example"]},"remote":{"url":"https://example.invalid"}}}',
            "tcp": "local_address\n0: 00000000:0BB8 0:0 0A\n",
        }.items():
            p = home / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            p.chmod(0o600)
        (home / ".ssh").chmod(0o700)
        base = [
            *credentials(home),
            *ssh(home),
            *tool_configs(home, True),
            browser(home, True),
            *network(False, home, home / "absent"),
            *platform_rules(True, fake),
        ]
    runs = []
    indices = [52, 60, 63, 61, 68, 74, 72, 78]
    remaining = [
        {"FILE-AWS", "FILE-K8S", "NPM-01", "GIT-02", "AI-01", "MAC-04", "SSH-02", "MAC-03"},
        {"FILE-AWS", "FILE-K8S", "NPM-01", "GIT-02", "AI-01", "MAC-04", "SSH-02"},
        {"FILE-AWS", "FILE-K8S", "NPM-01", "AI-01", "MAC-04"},
        {"FILE-AWS", "FILE-K8S", "NPM-01", "AI-01", "MAC-04", "FILE-GH"},
        {"FILE-AWS", "NPM-01", "AI-01", "MAC-04"},
        {"FILE-AWS", "NPM-01", "AI-01"},
        {"FILE-AWS", "NPM-01", "AI-01", "FILE-K8S"},
        {"FILE-AWS", "AI-01"},
    ]
    for i, index in enumerate(indices):
        engine, issues = lynis.parse(
            f"lynis_version=3.1.7\nlynis_tests_done=156\nhardening_index={index}\n"
            "report_datetime_end=sample\nsuggestion[]=CRYP-7902|sample\n"
            "suggestion[]=FINT-4350|sample\n"
        )
        rows = []
        for check in base:
            row = check.copy()
            if row["id"] in remaining[i]:
                row.update(status="fail", count=1, weight=5 if row["id"] == "AI-01" else row["weight"])
            if row["id"] == "NET-01" and i < 7:
                row.update(status="pass", note="Common local development ports only", count=None)
            if row["id"] == "WEB-01":
                row.update(status="review", count=2, weight=0)
            rows.append(row)
        when = datetime(2026, 11, 4, 17, 30, tzinfo=timezone.utc) + timedelta(weeks=i)
        runs.append(snapshot(rows + issues, engine, "macOS 26.1", when.isoformat()))
    return runs
