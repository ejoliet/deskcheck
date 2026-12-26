"""Foreground change detection using unprivileged observations on the local machine."""

from __future__ import annotations

import grp
import hashlib
import ipaddress
import json
import os
import selectors
import subprocess
import time
from collections import deque
from contextlib import contextmanager
from pathlib import Path

from . import notify
from .probes import Unavailable, command, firewall_config, home_path, read_file
from .share import stop


def listeners(mac):
    # netstat is system-wide on macOS. ss includes specific interface binds on Linux.
    data = command("/usr/sbin/netstat", "-an", "-p", "tcp") if mac else command("/usr/bin/ss", "-lnt")
    if not data:
        raise Unavailable
    ports = set()
    for line in data.splitlines():
        fields = line.split()
        if not fields or (fields[-1] if mac else fields[0]) != "LISTEN":
            continue
        if len(fields) < 4:
            raise Unavailable
        address, _, port = fields[3].rpartition("." if mac else ":")
        if address != "*":
            ip = ipaddress.ip_address(address.strip("[]").split("%")[0])
            if (getattr(ip, "ipv4_mapped", None) or ip).is_loopback:
                continue
        ports.add(int(port))
    return ports


def admins(mac):
    if mac:
        data = command("/usr/bin/dscl", ".", "-read", "/Groups/admin", "GroupMembership")
        if not data.startswith("GroupMembership:"):
            raise Unavailable
        return set(data.split()[1:])
    return set(grp.getgrnam("sudo").gr_mem)


def keys(home):
    path = home_path(home, ".ssh/authorized_keys")
    if not path:
        return "absent"
    return hashlib.sha256(read_file(path).encode()).digest()


def firewall(mac):
    if mac:
        data = command("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
        if "Firewall is enabled" in data:
            return True
        if "Firewall is disabled" in data:
            return False
    else:
        status = firewall_config()["status"]
        if status in ("pass", "review"):
            return status == "pass"
    raise Unavailable


class Changes:
    def __init__(self, mac, home, alerts):
        self.alerts = alerts
        self.checks = {
            "listeners": lambda: listeners(mac),
            "admins": lambda: admins(mac),
            "keys": lambda: keys(home),
            "firewall": lambda: firewall(mac),
        }
        self.previous = {}
        self.unavailable = set()
        self.firewall_name = "Application Firewall" if mac else "UFW startup preference only"

    def poll(self):
        for name, check in self.checks.items():
            try:
                value = check()
            except (Unavailable, KeyError, OSError, ValueError):
                if name not in self.unavailable:
                    if name in self.previous:
                        self.alerts.emit("coverage", name)
                    else:
                        print(f"Unavailable at baseline: {name}", flush=True)
                    self.unavailable.add(name)
                continue
            if name in self.unavailable:
                print(f"Visibility restored: {name}", flush=True)
                self.unavailable.remove(name)
            old = self.previous.get(name)
            self.previous[name] = value
            if old is None:
                if name == "listeners":
                    print("Baseline TCP ports outside loopback:", sorted(value), flush=True)
                if name == "firewall":
                    print(self.firewall_name, "enabled" if value else "disabled", flush=True)
                continue
            if name == "listeners":
                new = value - old
                desktop = new & {3389, 5900}
                if desktop:
                    self.alerts.emit("desktop", str(sorted(desktop)))
                if new - desktop:
                    self.alerts.emit("listener", str(sorted(new - desktop)))
            elif name == "admins" and value - old:
                self.alerts.emit("admins", f"{len(value - old)} added")
            elif name == "keys" and value != old:
                self.alerts.emit("keys")
            elif name == "firewall" and old and not value:
                self.alerts.emit("firewall", self.firewall_name)


class Logins:
    def __init__(self, alerts):
        self.alerts = alerts
        self.failures = deque(maxlen=5)

    def record(self, line, now):
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            return
        if not isinstance(entry, dict):
            return
        message = entry.get("MESSAGE", entry.get("eventMessage"))
        if not isinstance(message, str):
            return
        if message.startswith("Accepted "):
            self.alerts.emit("login")
        elif message.startswith("Failed "):
            self.failures.append(now)
            if len(self.failures) == 5 and now - self.failures[0] <= 60:
                self.alerts.emit("burst")
                self.failures.clear()


def log_command(mac):
    if mac:
        return [
            "/usr/bin/log",
            "stream",
            "--style",
            "ndjson",
            "--level",
            "info",
            "--predicate",
            'process IN {"sshd", "sshd-session", "sshd-auth"}',
        ]
    return [
        "/usr/bin/journalctl",
        "--system",
        "--no-pager",
        "--follow",
        "-n",
        "0",
        "-o",
        "json",
        "_COMM=sshd",
        "_COMM=sshd-session",
        "_COMM=sshd-auth",
    ]


@contextmanager
def follow(mac, alerts):
    try:
        child = subprocess.Popen(
            log_command(mac),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except OSError:
        alerts.emit("coverage", "SSH log stream unavailable.")
        yield None
        return
    try:
        yield child
    finally:
        stop(child)
        child.stdout.close()


def run(mac, topic, interval):
    alerts = notify.Alerts(topic)
    changes = Changes(mac, Path.home(), alerts)
    logins = Logins(alerts)
    print(f"Deskcheck Watch · polling every {interval}s · Ctrl-C to stop", flush=True)
    print(
        "SSH events depend on system log access. Missing or redacted records are invisible.", flush=True
    )
    if not mac and not command(
        "/usr/bin/journalctl",
        "--system",
        "--no-pager",
        "-n",
        "1",
        "-o",
        "json",
        "--output-fields=_COMM",
    ):
        alerts.emit("coverage", "No readable system journal entries. SSH detection may be unavailable.")
    with follow(mac, alerts) as child, selectors.DefaultSelector() as events:
        if child:
            events.register(child.stdout, selectors.EVENT_READ)
        if topic:
            alerts.emit("start")
        pending = b""
        next_poll = 0
        while True:
            if time.monotonic() >= next_poll:
                changes.poll()
                next_poll = time.monotonic() + interval
            delay = max(0, next_poll - time.monotonic())
            if not events.get_map():
                time.sleep(delay)
                continue
            if not events.select(delay):
                continue
            chunk = os.read(child.stdout.fileno(), 65536)
            if not chunk:
                events.unregister(child.stdout)
                alerts.emit("coverage", "SSH log stream stopped. Check system log permissions.")
                continue
            lines = (pending + chunk).split(b"\n")
            pending = lines.pop()[-65536:]
            for line in lines:
                logins.record(line, time.monotonic())
