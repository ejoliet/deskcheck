"""Local probes with bounded reads. No project code, agent or container is started."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

from .model import Rule

if sys.version_info >= (3, 11):
    import tomllib
else:
    tomllib = None


class Unavailable(Exception):
    """The check cannot be evaluated safely."""


def command(*args):
    try:
        result = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            timeout=8,
            cwd="/",
            check=False,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.decode("utf-8", "replace").strip() if result.returncode == 0 else ""


def read_file(path, limit=2**20):
    """Reject FIFOs, symbolic final components, large files and unreadable data."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise Unavailable
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise Unavailable
            return data.decode("utf-8")
    except (OSError, UnicodeError) as error:
        raise Unavailable from error


def home_path(home, name):
    """Return None only for missing paths. Reject links anywhere below home."""
    p = home
    for part in Path(name).parts:
        p = p / part
        try:
            if stat.S_ISLNK(p.lstat().st_mode):
                raise Unavailable
        except FileNotFoundError:
            return None
        except OSError as error:
            raise Unavailable from error
    return p


def obj(data):
    if not isinstance(data, dict):
        raise Unavailable
    return data


def structured(path):
    text = read_file(path)
    if path.suffix == ".toml":
        if tomllib is None:
            raise Unavailable
        return obj(tomllib.loads(text))
    return obj(json.loads(text))


def collect(home, names, predicate):
    """One definite finding wins over an unrelated unavailable file."""
    seen = bad = skipped = 0
    for name in names:
        try:
            path = home_path(home, name)
            if path is not None:
                result = predicate(path)
                if result is not None:
                    bad += int(result)
                    seen += 1
        except (OSError, ValueError, RecursionError, OverflowError, Unavailable):
            skipped += 1
    if bad:
        return "fail", bad
    if skipped:
        return "unknown", None
    return ("pass", seen) if seen else ("na", None)


def weak_mode(path, mask=0o077):
    meta = path.stat()
    if not stat.S_ISREG(meta.st_mode):
        raise Unavailable
    return bool(meta.st_mode & mask or meta.st_uid != os.getuid())


def check_files(
    home, group, check_id, label, priority, names, predicate, why, fix, review=False, verify=None
):
    status, count = collect(home, names, predicate)
    if status == "fail" and review:
        status = "review"
    rule = Rule(
        check_id,
        group,
        label,
        priority,
        why,
        fix,
        verify or "Rerun Deskcheck and confirm this finding clears.",
    )
    note = "Paths checked · " + ", ".join("~/" + n for n in names)
    row = rule.result(status, note, count if status in ("fail", "review") else None)
    if review:
        row["weight"] = 0
    return row


def credentials(home):
    # Only file ownership and modes are checked. Never open credential stores.
    for short, label, names in [
        ("AWS", "AWS", [".aws/credentials"]),
        ("GH", "GitHub CLI", [".config/gh/hosts.yml"]),
        ("STR", "Stripe CLI", [".config/stripe/config.toml"]),
        (
            "CF",
            "Cloudflare Wrangler",
            [
                ".wrangler/config/default.toml",
                ".config/.wrangler/config/default.toml",
                "Library/Preferences/.wrangler/config/default.toml",
            ],
        ),
        ("K8S", "Kubernetes", [".kube/config"]),
        ("DCK", "Docker client", [".docker/config.json"]),
        ("NET", "Network login", [".netrc"]),
    ]:
        yield check_files(
            home,
            "Credentials",
            "FILE-" + short,
            label + " file permissions",
            "High",
            names,
            weak_mode,
            "Other local accounts may be able to read or change sensitive settings. Only ownership and Unix mode bits were checked.",
            "Confirm the owner and review any access control lists. For a personal credentials file, restrict access to the owner (mode 600). Rotate any credentials that may have been disclosed.",
        )
    yield check_files(
        home,
        "System",
        "SHELL-01",
        "Shell startup file integrity",
        "High",
        [".profile", ".bashrc", ".bash_profile", ".zprofile", ".zshrc"],
        lambda p: weak_mode(p, 0o022),
        "Another account could change commands that run automatically in your shell.",
        "Verify the owner and remove unintended write access. Review unexpected startup commands with your administrator.",
    )
    yield check_files(
        home,
        "Credentials",
        "GIT-01",
        "Plaintext Git credential files",
        "High",
        [".git-credentials", ".config/git/credentials"],
        lambda p: stat.S_ISREG(p.stat().st_mode) and p.stat().st_size > 0,
        "A nonempty Git credential store can contain reusable passwords or tokens. Contents were not read.",
        "Move authentication to the macOS Keychain or a Linux secret service. Verify access, retire the plaintext copy and revoke exposed credentials.",
        True,
    )


def ssh(home):
    rule = Rule(
        "SSH-01",
        "Secure Shell",
        "SSH directory access",
        "High",
        "Another account may be able to change login or client settings.",
        "Review ownership and access lists on ~/.ssh. Set mode 700 for a personal directory.",
        "Run ls -ld ~/.ssh and confirm only your user has access.",
    )
    keys = Rule(
        "SSH-02",
        "Secure Shell",
        "Private key file permissions",
        "High",
        "Key files with broad permissions risk disclosure. The check uses filenames and metadata only.",
        "Review ownership, then use mode 600 or 400 on personal private keys. Replace any key that may have leaked.",
        "Check file permissions locally and rerun. Check passphrases separately.",
    )
    try:
        folder = home_path(home, ".ssh")
        if folder is None:
            yield rule.result("na")
            yield keys.result("na")
        else:
            meta = folder.stat()
            if not stat.S_ISDIR(meta.st_mode):
                raise Unavailable
            yield rule.result("fail" if meta.st_mode & 0o077 or meta.st_uid != os.getuid() else "pass")
            yield key_modes(home, folder, keys)
    except (OSError, Unavailable):
        yield rule.result("unknown")
        yield keys.result("unknown")
    for idx, name, pattern, fix in [
        (
            "03",
            "SSH agent forwarding",
            r"forwardagent[\s=]+yes\b",
            "Remove broad ForwardAgent settings. Enable forwarding only for the specific trusted host that requires it.",
        ),
        (
            "04",
            "SSH host identity checks",
            r"stricthostkeychecking[\s=]+(?:no|off)\b",
            "Remove the override. Verify host fingerprints through a trusted channel before accepting a new host.",
        ),
    ]:

        def matches(p, pattern=pattern):
            data = read_file(p)
            if re.search(r"(?im)^\s*" + pattern, data):
                return True
            if re.search(r"(?im)^\s*include[\s=]", data):
                raise Unavailable
            return False

        yield check_files(
            home,
            "Secure Shell",
            "SSH-" + idx,
            name,
            "Medium",
            [".ssh/config"],
            matches,
            "This directive can apply to individual hosts. Included files and effective per-host settings require manual review.",
            fix,
            review=True,
        )


def key_modes(home, folder, rule):
    try:
        names = {entry.name for entry in folder.iterdir()}
        keys = [
            ".ssh/" + n
            for n in names
            if not n.endswith((".pub", "-cert.pub"))
            and (n.startswith("id_") or n.endswith((".pem", ".key")) or n + ".pub" in names)
        ]
        status, count = collect(home, keys, weak_mode)
        return rule.result(
            status,
            "Checked id_*, *.pem, *.key and files with a matching .pub under ~/.ssh.",
            count if status == "fail" else None,
        )
    except (OSError, Unavailable):
        return rule.result("unknown")


def tool_configs(home, mac):
    for idx, title, files, regex, fix in [
        (
            "NPM-01",
            "npm registry certificate checks",
            [".npmrc"],
            r"strict-ssl\s*=\s*false\b",
            "Remove strict-ssl=false. Install the correct certificate authority for your registry.",
        ),
        (
            "NPM-02",
            "Unencrypted npm registry",
            [".npmrc"],
            r"(?:@[^: ]+:)?registry\s*=\s*http://",
            "Use an HTTPS registry and confirm the registry certificate with your administrator.",
        ),
        (
            "GIT-02",
            "Git certificate checks",
            [".gitconfig", ".config/git/config"],
            r"sslverify\s*=\s*(?:false|no|off|0)\b",
            "Remove sslVerify=false from the relevant HTTP section. Configure the correct certificate authority.",
        ),
        (
            "PIP-01",
            "Python package trust exceptions",
            [".pip/pip.conf", ".config/pip/pip.conf", "Library/Application Support/pip/pip.conf"]
            if mac
            else [".pip/pip.conf", ".config/pip/pip.conf"],
            r"trusted-host\s*=\s*\S+",
            "Review trusted-host exceptions. Prefer a verified HTTPS package index.",
        ),
    ]:
        yield check_files(
            home,
            "Supply chain",
            idx,
            title,
            "High",
            files,
            lambda p, regex=regex: bool(re.search(r"(?im)^[ \t]*" + regex, read_file(p))),
            "An explicit user setting can weaken verification of downloaded code. Scope, includes and environment overrides need separate review.",
            fix,
            review=idx == "PIP-01",
        )
    yield check_files(
        home,
        "Supply chain",
        "NPM-03",
        "npm settings file permissions",
        "Medium",
        [".npmrc"],
        weak_mode,
        "Registry authentication can be stored in this file. No token values are collected.",
        "Move secrets to a credential provider. Restrict a personal file to its owner (mode 600).",
        True,
    )
    yield check_files(
        home,
        "AI agents",
        "AI-01",
        "Codex filesystem sandbox",
        "High",
        [".codex/config.toml"],
        lambda p: structured(p).get("sandbox_mode") == "danger-full-access",
        "The user configuration requests unrestricted filesystem access. Managed policy or a session override may change the effective setting.",
        "Set sandbox_mode to workspace-write or read-only. Restart Codex and verify the active sandbox.",
    )
    yield check_files(
        home,
        "AI agents",
        "AI-02",
        "Claude Code permission defaults",
        "High",
        [".claude/settings.json"],
        lambda p: obj(structured(p).get("permissions", {})).get("defaultMode") == "bypassPermissions",
        "The file requests permission bypass for agent actions.",
        "Remove the bypassPermissions default. Start a new session and verify permission prompts.",
    )
    files = [
        ".cursor/mcp.json",
        ".claude.json",
        ".codex/config.toml",
        "Library/Application Support/Code/User/mcp.json" if mac else ".config/Code/User/mcp.json",
        "Library/Application Support/Claude/claude_desktop_config.json"
        if mac
        else ".config/Claude/claude_desktop_config.json",
    ]
    for idx, title, test, why, fix, review in [
        (
            "01",
            "MCP server file integrity",
            lambda p: weak_mode(p, 0o022),
            "Another user could replace a configured Model Context Protocol (MCP) command.",
            "Confirm ownership and remove group and other write access from personal agent configuration.",
            False,
        ),
        (
            "02",
            "Unpinned MCP launch commands",
            unpinned,
            "A package runner can download changed code the next time an agent starts.",
            "Check the package publisher and pin a reviewed version in the server arguments. Restart the client.",
            True,
        ),
        (
            "03",
            "MCP transport encryption",
            insecure_transport,
            "An external Model Context Protocol endpoint appears to use unencrypted HTTP.",
            "Verify the server and use an authenticated HTTPS endpoint. Keep local endpoints on loopback.",
            False,
        ),
    ]:

        def applies(p, test=test, idx=idx):
            servers = server_list(p)
            if idx == "03":
                servers = [s for s in servers if "url" in s]
            if idx == "02":
                servers = [s for s in servers if "command" in s]
            if not servers:
                return None
            return test(p) if idx == "01" else any(test(s) for s in servers)

        yield check_files(
            home,
            "AI agents",
            "MCP-" + idx,
            title,
            "High" if idx != "02" else "Medium",
            files,
            applies,
            why,
            fix,
            review,
        )


def server_list(path):
    data = structured(path)
    servers = []
    for key in ("servers", "mcpServers", "mcp_servers"):
        servers.extend(obj(v) for v in obj(data.get(key, {})).values())
    return servers


def unpinned(server):
    runner = Path(str(server.get("command", ""))).name
    if runner not in ("npx", "uvx", "bunx"):
        return False
    args = server.get("args", [])
    if not isinstance(args, list):
        raise Unavailable
    package = next((a for a in args if isinstance(a, str) and not a.startswith("-")), "")
    return not re.search(r"(?:@|==)\d+\.\d+(?:\.\d+)+(?:[-+][\w.-]+)?$", package)


def insecure_transport(server):
    from urllib.parse import urlsplit

    url = str(server.get("url", ""))
    parsed = urlsplit(url)
    return parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1")


def browser(home, mac):
    rule = Rule(
        "WEB-01",
        "Browser",
        "Extensions with broad site access",
        "Medium",
        "An installed manifest requests access across websites. A disabled extension or an older version can also match.",
        "Open Extensions in Chrome or Chromium. Review site access, remove unused extensions and limit others to specific sites.",
        "Review the active profile in the browser. Deskcheck only checks Default profile manifests.",
    )
    roots = (
        ["Library/Application Support/Google/Chrome", "Library/Application Support/Chromium"]
        if mac
        else [".config/google-chrome", ".config/chromium", "snap/chromium/common/chromium"]
    )
    broad = total = errors = 0
    try:
        for root in roots:
            parent = home_path(home, root + "/Default/Extensions")
            if parent is None:
                continue
            for folder in parent.iterdir():
                if not re.fullmatch("[a-p]{32}", folder.name):
                    continue
                if folder.is_symlink():
                    errors += 1
                    continue
                found = False
                for version in folder.iterdir():
                    try:
                        p = home_path(home, (version / "manifest.json").relative_to(home))
                        if not p:
                            continue
                        data = structured(p)
                        groups = [data.get("host_permissions", []), data.get("permissions", [])]
                        for script in data.get("content_scripts", []):
                            groups.append(obj(script).get("matches", []))
                        if any(not isinstance(g, list) for g in groups):
                            raise Unavailable
                        if any(
                            v in ["<all_urls>", "*://*/*", "https://*/*", "http://*/*"]
                            for group in groups
                            for v in group
                        ):
                            found = True
                        total += 1
                    except (TypeError, OSError, RecursionError, Unavailable, ValueError):
                        errors += 1
                broad += int(found)
    except (OSError, Unavailable):
        errors += 1
    status = "review" if broad else "unknown" if errors else "pass" if total else "na"
    # A manifest observation is advisory regardless of outcome.
    return {
        **rule.result(status, "Chrome and Chromium · Default profile only", broad or None),
        "weight": 0,
    }


# Local socket table only. No probes to the network or Docker API.
DEV_PORTS = {2375, 3000, 4200, 5000, 5173, 5432, 6379, 8000, 8080, 8888, 9229, 11434, 27017}


def linux_listeners(net):
    ports = set()
    for proto in ("tcp", "tcp6"):
        try:
            lines = (net / proto).read_text().splitlines()
        except FileNotFoundError:
            if proto == "tcp6":
                continue
            raise
        if not lines or "local_address" not in lines[0]:
            raise Unavailable
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 4:
                raise Unavailable
            addr, port = fields[1].split(":")
            if fields[3] == "0A" and int(addr, 16) == 0:
                ports.add(int(port, 16))
    return ports & DEV_PORTS


def mac_listeners():
    data = command("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn")
    if not data or not re.search(r"(?m)^n.+:\d+$", data):
        raise Unavailable
    return {int(v) for v in re.findall(r"(?m)^n(?:\*|0\.0\.0\.0|\[::\]):(\d+)$", data)} & DEV_PORTS


def network(mac, net=Path("/proc/net"), sock=Path("/var/run/docker.sock")):
    rule = Rule(
        "NET-01",
        "Network",
        "Development ports on all interfaces",
        "Medium",
        "A process listens beyond loopback on a common development port. This alone cannot establish external reachability.",
        "Check which process owns the port. For local work, bind it to 127.0.0.1 or ::1. For Docker, publish the port explicitly on loopback.",
        "Restart the service and rerun. Check intentional network services against your firewall policy.",
    )
    try:
        ports = mac_listeners() if mac else linux_listeners(net)
        note = (
            "Wildcard ports · " + ", ".join(map(str, sorted(ports)))
            if ports
            else "Common local development ports only"
        )
        yield rule.result("review" if ports else "pass", note, len(ports) or None) | {"weight": 0}
    except (OSError, ValueError, Unavailable):
        yield rule.result("unknown") | {"weight": 0}
    rule = Rule(
        "DCK-01",
        "Containers",
        "Docker socket access",
        "High",
        "A world-writable local Docker socket lets other accounts control the daemon.",
        "Review the Docker service and socket owner. Restore the vendor's socket permissions and prefer rootless Docker where feasible.",
        "Inspect the active socket after restarting Docker. Review docker group membership separately.",
    )
    try:
        mode = sock.stat().st_mode
        status = "fail" if mode & 0o002 else "pass"
        if not stat.S_ISSOCK(mode):
            status = "unknown"
    except FileNotFoundError:
        status = "na"
    except OSError:
        status = "unknown"
    yield rule.result(status, "Default Docker socket only · /var/run/docker.sock")


def platform_rules(mac, run=command):
    if mac:
        specs = [
            (
                "MAC-01",
                "FileVault disk encryption",
                ("/usr/bin/fdesetup", "status"),
                r"FileVault is On\b",
                r"FileVault is Off\b",
                "Verify the recovery key plan before enabling FileVault in Privacy & Security.",
            ),
            (
                "MAC-02",
                "System Integrity Protection",
                ("/usr/bin/csrutil", "status"),
                r"status: enabled\.",
                r"status: disabled\.",
                "Review the reason for disabling protection with the device administrator. Follow Apple’s Recovery instructions to restore it.",
            ),
            (
                "MAC-03",
                "Gatekeeper application checks",
                ("/usr/sbin/spctl", "--status"),
                r"assessments enabled",
                r"assessments disabled",
                "In Privacy & Security, choose the App Store and identified developers. Review exceptions.",
            ),
            (
                "MAC-04",
                "Application firewall",
                ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"),
                r"Firewall is enabled",
                r"Firewall is disabled",
                "In Network → Firewall, review incoming connections and enable the firewall if your policy permits.",
            ),
        ]
    else:
        specs = [
            (
                "LNX-01",
                "AppArmor service",
                ("/usr/bin/systemctl", "show", "apparmor.service", "-p", "ActiveState", "--value"),
                r"^active$",
                r"^(inactive|failed)$",
                "Check AppArmor status and confirm the expected profiles are enforced with your administrator.",
            ),
            (
                "LNX-02",
                "Automatic package upgrades",
                ("/usr/bin/apt-config", "dump"),
                r'(?im)^APT::Periodic::Unattended-Upgrade\s+"(?:[1-9]\d*|always)"',
                r'(?im)^APT::Periodic::Unattended-Upgrade\s+"0"',
                "Review Software & Updates → Updates. Enable automatic security updates and verify recent unattended-upgrades logs.",
            ),
        ]
    for key, title, cmd, good, bad, fix in specs:
        data = run(*cmd)
        status = "pass" if re.search(good, data) else "fail" if re.search(bad, data) else "unknown"
        yield Rule(
            key,
            "System",
            title,
            "Medium" if key in ("MAC-04", "LNX-01") else "High",
            "This is a point-in-time check of the indicated OS setting. Verify any managed policy before making changes.",
            fix,
            "Check again with " + " ".join(cmd),
        ).result(status, "Local setting · " + title)
    if not mac:
        yield firewall_config()
        rule = Rule(
            "LNX-03",
            "System",
            "Root disk encryption evidence",
            "High",
            "The root filesystem may be on an encrypted volume. A separate home volume needs its own verification.",
            "Verify encryption in Disks. If missing, plan a verified backup and a supported encrypted migration before changing partitions.",
            "Use lsblk -o NAME,TYPE,MOUNTPOINTS to check the storage stack.",
        )
        dev = run("/usr/bin/findmnt", "-n", "-o", "SOURCE", "/").split("[")[0]
        output = run("/usr/bin/lsblk", "-sno", "TYPE", dev) if dev.startswith("/dev/") else ""
        types = output.split()
        status = "pass" if "crypt" in types else "review" if "disk" in types else "unknown"
        yield rule.result(status, "Root block device ancestry · dm-crypt only") | {"weight": 0}


def inspect_user(home, mac):
    return [
        *credentials(home),
        *ssh(home),
        *tool_configs(home, mac),
        browser(home, mac),
        *network(mac),
        *platform_rules(mac),
    ]


def firewall_config(path=Path("/etc/ufw/ufw.conf")):
    rule = Rule(
        "LNX-04",
        "Network",
        "Ubuntu firewall startup setting",
        "Medium",
        "Uncomplicated Firewall (UFW) appears disabled at startup. Another firewall may be active.",
        "Review your firewall policy and allow required remote access before changing it. Confirm the expected firewall starts after reboot.",
        "Check the active rules with your administrator. This probe reads the startup preference only.",
    )
    try:
        text = read_file(path)
        if re.search(r"(?im)^ENABLED=yes\s*$", text):
            status = "pass"
        elif re.search(r"(?im)^ENABLED=no\s*$", text):
            status = "review"
        else:
            status = "unknown"
    except Unavailable:
        try:
            path.lstat()
            status = "unknown"
        except FileNotFoundError:
            status = "na"
        except OSError:
            status = "unknown"
    return rule.result(status, "/etc/ufw/ufw.conf · startup only") | {"weight": 0}
