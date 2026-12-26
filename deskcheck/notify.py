"""Optional ntfy delivery. Only fixed labels cross the network boundary."""

import os
import re
import secrets
import stat
import sys
import time
from http.client import HTTPException, HTTPSConnection

from .probes import Unavailable, read_file

LABELS = {
    "start": "Watch started. Test notification.",
    "login": "SSH authentication succeeded. Check whether you expected it.",
    "burst": "Repeated SSH authentication failures.",
    "keys": "Your SSH authorized keys changed.",
    "admins": "Administrator group membership increased.",
    "firewall": "Firewall setting changed to disabled.",
    "listener": "New non-loopback TCP listener.",
    "desktop": "New remote desktop listener on a common port.",
    "coverage": "Watch lost visibility. Check the terminal.",
}


def setup(folder):
    path = folder / "ntfy-topic"
    if not os.path.lexists(path):
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ValueError("First --ntfy setup needs an interactive terminal.")
        topic = "deskcheck-" + secrets.token_hex(16)
        print("Subscribe in the ntfy iPhone app on ntfy.sh. Keep this topic private.\n" + topic)
        try:
            input("Press Enter when subscribed to send a test and start Watch. ")
        except EOFError as exc:
            raise ValueError("ntfy setup canceled.") from exc
        with path.open("x", encoding="ascii") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(topic + "\n")
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("ntfy-topic must be a private file owned by you (mode 600).")
    try:
        topic = read_file(path, 100).strip()
    except Unavailable as exc:
        raise ValueError("Cannot read ntfy-topic.") from exc
    if not re.fullmatch(r"deskcheck-[a-f0-9]{32}", topic):
        raise ValueError("Invalid ntfy-topic. Move it aside to repeat setup.")
    return topic


def publish(topic, kind):
    conn = HTTPSConnection("ntfy.sh", timeout=5)
    try:
        conn.request(
            "POST",
            "/" + topic,
            LABELS[kind].encode("ascii"),
            {"Title": "Deskcheck", "Content-Type": "text/plain"},
        )
        return 200 <= conn.getresponse().status < 300
    except (OSError, HTTPException):
        return False
    finally:
        conn.close()


class Alerts:
    def __init__(self, topic=None):
        self.topic = topic
        self.sent = {}

    def emit(self, kind, detail=""):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S %z")
        print(stamp, LABELS[kind], detail, flush=True)
        now = time.monotonic()
        if self.topic and now - self.sent.get(kind, -60) >= 60:
            self.sent[kind] = now
            if not publish(self.topic, kind):
                print("ntfy delivery failed. Local monitoring continues.", file=sys.stderr, flush=True)
            elif kind == "start":
                print("ntfy accepted the test message. Check your phone.", flush=True)
