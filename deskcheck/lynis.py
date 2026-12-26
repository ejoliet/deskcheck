"""Thin CLI adapter. Keep sensitive stdout, report lines and log data out of snapshots."""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from . import portable
from .model import Rule
from .probes import Unavailable, read_file

LOCAL_PROFILE = """skip-upgrade-test=yes
skip-plugins=yes
skip-test=NETW-2704
skip-test=NETW-2705
skip-test=NETW-2706
skip-test=PKGS-7392
skip-test=PKGS-7394
skip-test=PKGS-7398
"""

# Fixed text only. The free-form fields may include local names, paths or URLs.
GUIDES = {
    "LYNIS": (
        "Lynis release age",
        "Check the version provided by your package manager and update if appropriate.",
    ),
    "BOOT-5180": (
        "Startup services",
        "Verify that enabled startup services are expected for this laptop.",
    ),
    "BOOT-5264": (
        "System service isolation",
        "Review systemd service restrictions. Test overrides individually in a noncritical environment.",
    ),
    "AUTH-9228": (
        "Local account consistency",
        "Ask an administrator to run a read-only account consistency check with pwck -r.",
    ),
    "AUTH-9230": (
        "Password hashing policy",
        "Review login.defs and the active authentication policy with the system administrator.",
    ),
    "AUTH-9262": (
        "Password quality policy",
        "Confirm that the login service enforces your organization's password policy.",
    ),
    "AUTH-9286": (
        "Password aging policy",
        "Compare local password aging settings with your account policy before changing them.",
    ),
    "AUTH-9328": (
        "Default file creation permissions",
        "Check the default umask in a new shell. Use restrictive permissions for personal files.",
    ),
    "KRNL-5788": (
        "Kernel boot image location",
        "Confirm the expected boot image layout. Container environments often lack a host boot image.",
    ),
    "KRNL-6000": (
        "Kernel settings",
        "Review the reported sysctl differences against your OS defaults. Check VPN and container requirements first.",
    ),
    "FILE-6310": (
        "Filesystem capacity isolation",
        "Monitor available space and evaluate quotas. Avoid repartitioning without a tested backup.",
    ),
    "FILE-6362": (
        "Shared temporary directory",
        "Confirm that shared temporary directories have the expected ownership and sticky bit.",
    ),
    "FILE-7524": (
        "System file permissions",
        "Compare the affected files against vendor defaults. Check ownership before changing permissions.",
    ),
    "HOME-9304": (
        "Home directory permissions",
        "Review access to home directories and remove unintended group or public access.",
    ),
    "USB-1000": (
        "Removable storage policy",
        "Confirm which USB storage devices are permitted before limiting driver access.",
    ),
    "STRG-1846": (
        "External storage drivers",
        "Review whether your hardware and backup devices require the storage driver.",
    ),
    "NAME-4028": (
        "DNS domain configuration",
        "Verify the expected DNS search domain for this network and VPN.",
    ),
    "PKGS-7370": (
        "Package integrity verification",
        "Review whether the local package integrity tools meet your needs.",
    ),
    "PKGS-7392": (
        "Security updates",
        "Review pending updates in Software Updater and apply supported security fixes.",
    ),
    "PKGS-7420": (
        "Automatic package updates",
        "Confirm scheduled security updates are active and review their most recent run.",
    ),
    "NETW-3200": (
        "Optional network protocols",
        "Check whether these protocols are used by the workstation before disabling any.",
    ),
    "LOGG-2130": (
        "System log collection",
        "Check that your configured logging service records recent events.",
    ),
    "LOGG-2138": (
        "Kernel log collection",
        "Verify kernel messages reach your system journal. A modern journal service can replace klogd.",
    ),
    "BANN-7126": (
        "Local login banner",
        "Verify whether your organization requires a login notice on this workstation.",
    ),
    "BANN-7130": (
        "Remote login banner",
        "Confirm any remote login notice requirements with the system owner.",
    ),
    "SCHD-7704": (
        "Scheduled task ownership",
        "Have the administrator check that scheduled task files belong to the intended account.",
    ),
    "ACCT-9622": (
        "Process accounting",
        "Decide whether process history is required. Set appropriate retention and access restrictions.",
    ),
    "ACCT-9626": (
        "System activity records",
        "Check your monitoring requirements before enabling additional system statistics.",
    ),
    "ACCT-9628": (
        "System audit logging",
        "Review local audit policy and log retention before enabling more logging.",
    ),
    "TIME-3104": (
        "Clock synchronization",
        "Check automatic time synchronization and verify that the clock is accurate.",
    ),
    "CRYP-7902": (
        "Certificate expiration",
        "Review expiry dates in the local certificate manager and renew certificates still in use.",
    ),
    "FINT-4350": (
        "File integrity monitoring",
        "Check whether existing endpoint protection monitors critical system files.",
    ),
    "TOOL-5002": (
        "Configuration management",
        "Check whether policy requires a configuration management agent on personal laptops.",
    ),
    "HRDN-7222": (
        "Compiler access",
        "Development machines often require compilers. Confirm the intended users and isolate untrusted builds.",
    ),
    "HRDN-7230": (
        "Malware monitoring",
        "Check the status of existing endpoint protection before installing another scanner.",
    ),
    "SSH-7408": (
        "Remote login policy",
        "Review the SSH server settings with the administrator. Keep a recovery session available while testing changes.",
    ),
    "FIRE-4512": (
        "Firewall rules",
        "Confirm which firewall manages this system and review its active incoming policy before changing rules.",
    ),
}


def incomplete(reason):
    return dict(index=None, version=None, tests=None, error=reason), []


def parse(text):
    fields = {}
    records = Counter()
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key in {"hardening_index", "lynis_version", "lynis_tests_done", "report_datetime_end"}:
            if key in fields:
                raise ValueError("ambiguous Lynis report")
            fields[key] = value.strip()
        elif key in ("suggestion[]", "warning[]"):
            code = value.partition("|")[0]
            if not re.fullmatch(r"(?:[A-Z]{2,8}-\d{3,6}|LYNIS)", code):
                code = "OTHER"
            records[key, code] += 1
    version = fields.get("lynis_version", "")
    if not (
        re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){1,3}", version)
        and re.fullmatch(r"\d{1,3}", fields.get("hardening_index", ""))
        and re.fullmatch(r"[1-9]\d{0,5}", fields.get("lynis_tests_done", ""))
        and fields.get("report_datetime_end")
    ):
        raise ValueError("incomplete Lynis report")
    index = int(fields["hardening_index"])
    if index > 100:
        raise ValueError("invalid Lynis index")
    rows = []
    for (kind, code), n in records.items():
        warn = kind == "warning[]"
        title, fix = GUIDES.get(
            code,
            (
                "Review Lynis test " + code,
                "Inspect the test in a separate local Lynis audit. Verify the finding against your system policy before changing settings.",
            ),
        )
        rule = Rule(
            ("W-" if warn else "S-") + code,
            "Lynis",
            title,
            "High" if warn else "Low",
            "Lynis flagged this test. Account permissions and machine role can affect its result. Free-form output is excluded for privacy.",
            fix,
            "Run lynis audit system separately to inspect the local details for "
            + code
            + ". Keep its raw logs private.",
            "Lynis",
        )
        rows.append(
            rule.result(
                "fail" if warn else "review", ("Warning" if warn else "Suggestion") + " · " + code, n
            )
        )
    return dict(index=index, version=version, tests=int(fields["lynis_tests_done"]), error=None), rows


def run(timeout=300, executable=None, *, cache_dir=None, allow_download=True):
    # Empty or relative PATH entries can resolve an executable in an untrusted project.
    search = [p for p in os.get_exec_path() if os.path.isabs(p) and Path(p).resolve() != Path.cwd()]
    search.extend(("/usr/sbin", "/usr/local/sbin", "/opt/homebrew/bin", "/usr/local/bin"))
    path = executable or shutil.which("lynis", path=os.pathsep.join(search))
    if not path and cache_dir is None:
        return incomplete("Lynis was not found and no cache directory was provided.")
    try:
        # Avoid Lynis loading include files or profiles from the caller's project.
        with tempfile.TemporaryDirectory(prefix="deskcheck-", dir="/tmp") as d:
            root = Path(d)
            data = root / "result.dat"
            profile = root / "local.prf"
            profile.write_text(LOCAL_PROFILE, encoding="ascii")
            if path:
                work = root
                args = [os.path.abspath(path), "audit", "system"]
            else:
                work = portable.prepare(cache_dir, root, allow_download)
                args = [
                    "/bin/sh",
                    "./lynis",
                    "audit",
                    "system",
                    "--usecwd",
                    "--plugin-dir",
                    "./plugins",
                ]
            args += [
                "--no-plugins",
                "--no-colors",
                "--profile",
                str(profile),
                "--logfile",
                str(root / "run.log"),
                "--report-file",
                str(data),
            ]
            env = {
                "HOME": str(Path.home()),
                "LC_ALL": "C",
                "TMPDIR": d,
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
            }
            proc = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                cwd=work,
                start_new_session=True,
            )
            try:
                code = proc.wait(timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as err:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                if isinstance(err, KeyboardInterrupt):
                    raise
                return incomplete("Lynis timed out. Increase --timeout and retry.")
            if code not in (0, 78):
                return incomplete(
                    f"Lynis exited with status {code}. Check the installation with lynis audit system."
                )
            return parse(read_file(data, 16 * 1024 * 1024))
    except portable.EngineError as exc:
        return incomplete(str(exc))
    except (Unavailable, ValueError):
        return incomplete(
            "The Lynis report was missing, incomplete or unreadable. Check the installed version."
        )
    except OSError:
        return incomplete("Could not start Lynis or create private temporary files. Check permissions.")
