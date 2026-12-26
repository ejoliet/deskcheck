"""Command-line entry point and private local history."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import platform
import signal
import stat
import sys
import tempfile
import webbrowser
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path

from . import SCHEMA, VERSION, lynis, notify, share, terminal, watch
from .model import snapshot
from .probes import Unavailable, inspect_user, read_file
from .report import render


def identify():
    mac = sys.platform == "darwin"
    if mac:
        label = "macOS " + platform.mac_ver()[0]
    elif sys.platform.startswith("linux"):
        label = "Linux"
        try:
            info = platform.freedesktop_os_release()
            label = info.get("NAME", "Linux") + " " + info.get("VERSION_ID", "")
        except (OSError, AttributeError):
            pass
    else:
        raise ValueError("Deskcheck requires macOS or Linux.")
    return mac, label.strip()


def partition():
    # Avoid mixing hosts with shared home directories. Never include the hostname in HTML.
    raw = f"{platform.system()}|{platform.node()}|{os.getuid()}|{SCHEMA}"
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


def private_dir(path):
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except FileExistsError as error:
        raise ValueError("The selected state location is not a directory.") from error
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("Select a private, user-owned state directory (mode 700) without a symlink.")


@contextmanager
def locked(folder):
    fd = os.open(folder / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Invalid lock file.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as err:
            raise ValueError("Another audit is running in this directory.") from err
        yield
    finally:
        os.close(fd)


def atomic(path, text):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def history(path):
    if not os.path.lexists(path):
        return []
    try:
        data = json.loads(read_file(path, 32 * 1024 * 1024))
        if data["schema"] != SCHEMA or not isinstance(data["runs"], list):
            raise ValueError
        for entry in data["runs"]:
            datetime.fromisoformat(entry["date"])
            if not isinstance(entry["os"], str) or not isinstance(entry["rows"], list):
                raise ValueError
            keys = {
                "date",
                "os",
                "rows",
                "lynis",
                "score",
                "local",
                "earned",
                "possible",
                "unknown",
                "coverage",
            }
            if not keys.issubset(entry) or not {"index", "tests", "version", "error"}.issubset(
                entry["lynis"]
            ):
                raise ValueError
            for row in entry["rows"]:
                if not {
                    "id",
                    "category",
                    "source",
                    "priority",
                    "status",
                    "title",
                    "note",
                    "weight",
                    "why",
                    "fix",
                    "verify",
                    "count",
                }.issubset(row):
                    raise ValueError
        return data["runs"][-59:]
    except (KeyError, ValueError, TypeError, RecursionError, Unavailable) as err:
        raise ValueError("Unreadable history. Preserve it and retry with a fresh --state-dir.") from err


def audit(options):
    mac, label = identify()
    home = Path.home()
    base = options.state_dir or home / ".deskcheck"
    folder = base.expanduser().absolute()
    if options.demo:
        folder = folder / "example"
    private_dir(folder)
    output = folder / "report.html"
    with locked(folder):
        if options.demo:
            from .demo import examples

            runs = examples()
        else:
            path = folder / ("history-" + partition() + ".json")
            runs = history(path)
            if options.skip_lynis:
                engine, issues = lynis.incomplete("Lynis was skipped for this run.")
            else:
                print("Running Lynis as your current user…", flush=True)
                engine, issues = lynis.run(
                    options.timeout, cache_dir=folder, allow_download=not options.no_download
                )
            print("Checking local developer and system settings…", flush=True)
            rows = inspect_user(home, mac)
            when = datetime.now(timezone.utc).isoformat(timespec="seconds")
            runs.append(snapshot(rows + issues, engine, label, when))
        report = render(runs, options.demo)
        if not options.demo:
            atomic(path, json.dumps(dict(schema=SCHEMA, runs=runs), separators=(",", ":")))
        atomic(output, report)
    current = runs[-1]
    if options.demo:
        print("Sample data only. No audit was performed.")
    if current["lynis"]["error"]:
        print(current["lynis"]["error"], file=sys.stderr)
    if current["score"] is None:
        print("Incomplete audit. Combined score withheld.", file=sys.stderr)
    else:
        print(
            f"Deskcheck {current['score']}/100   Lynis {current['lynis']['index']}/100   Local {current['local']}/100"
        )
    if options.terminal:
        terminal.summary(runs)
    print("Report", output, flush=True)
    if options.open and not webbrowser.open(output.as_uri()):
        print("Open the report manually in a browser.", file=sys.stderr)
    return (0 if current["score"] is not None else 2), current, folder


def execute(opts):
    mac, _ = identify()
    topic = None
    if opts.ntfy:
        folder = (opts.state_dir or Path.home() / ".deskcheck").expanduser().absolute()
        private_dir(folder)
        topic = notify.setup(folder)
    sharing = opts.tunnel or opts.serve
    if opts.mode == "watch" and not (opts.terminal or opts.open or sharing):
        watch.run(mac, topic, opts.interval)
        return 0
    status, current, folder = audit(opts)
    session = share.sharing(render([current], opts.demo), folder, opts) if sharing else nullcontext()
    with session as done:
        if opts.mode == "watch":
            watch.run(mac, topic, opts.interval)
        elif done:
            done.wait()
    return status


def interrupt(signum, frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(
        prog="deskcheck", description="Audit this user’s workstation. Never run with sudo."
    )
    parser.add_argument(
        "mode",
        nargs="?",
        default="audit",
        choices=("audit", "watch"),
        help="run an audit (default) or monitor local changes until stopped",
    )
    parser.add_argument(
        "--terminal", action="store_true", help="print findings, fixes and recent scores"
    )
    parser.add_argument("--interval", type=int, help="Watch polling interval in seconds (default 15)")
    parser.add_argument("--ntfy", action="store_true", help="pair ntfy and send generic Watch alerts")
    sharing = parser.add_mutually_exclusive_group()
    sharing.add_argument("--serve", action="store_true", help="serve the latest audit on loopback only")
    sharing.add_argument(
        "--tunnel", action="store_true", help="share the latest audit via email-protected Cloudflare"
    )
    parser.add_argument("--email", help="one allowed address for --tunnel")
    parser.add_argument("--minutes", type=int, help="sharing lifetime in minutes (default 10, max 60)")
    parser.add_argument(
        "--open", action="store_true", help="open the offline report in your default browser"
    )
    parser.add_argument("--state-dir", type=Path, help="private output directory, default ~/.deskcheck")
    parser.add_argument(
        "--timeout", type=int, default=300, help="maximum Lynis runtime in seconds (default 300)"
    )
    parser.add_argument(
        "--no-download",
        action="store_true",
        help="disable Deskcheck downloads of Lynis and cloudflared",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--skip-lynis", action="store_true", help="run local checks only, withhold the combined score"
    )
    group.add_argument(
        "--demo",
        action="store_true",
        help="create a sample report in example/ without inspecting the laptop",
    )
    parser.add_argument("--version", action="version", version=VERSION)
    opts = parser.parse_args()
    if opts.tunnel and not share.valid_email(opts.email or ""):
        parser.error("--tunnel requires --email with one exact address")
    if opts.email is not None and not opts.tunnel:
        parser.error("--email requires --tunnel")
    if opts.minutes is not None and not (opts.serve or opts.tunnel):
        parser.error("--minutes requires --serve or --tunnel")
    if opts.mode != "watch" and (opts.ntfy or opts.interval is not None):
        parser.error("--ntfy and --interval require watch")
    if opts.mode == "watch" and opts.demo:
        parser.error("--demo cannot monitor a real machine")
    opts.interval = 15 if opts.interval is None else opts.interval
    opts.minutes = 10 if opts.minutes is None else opts.minutes
    if not 1 <= opts.interval <= 3600 or not 1 <= opts.minutes <= 60:
        parser.error("use 1–3600 seconds for --interval and 1–60 for --minutes")
    if opts.timeout < 1 or opts.timeout > 3600:
        parser.error("--timeout must be between 1 and 3600 seconds")
    if os.geteuid() == 0 and not opts.demo:
        print(
            "Run Deskcheck as your normal user without sudo. It audits that user's home directory.",
            file=sys.stderr,
        )
        return 1
    old = os.umask(0o077)
    saved = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGHUP, signal.SIGTERM)}
    try:
        return execute(opts)
    except (OSError, ValueError) as err:
        print(f"Deskcheck stopped. {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Deskcheck stopped.", file=sys.stderr)
        return 130
    finally:
        for sig, original in saved.items():
            signal.signal(sig, original)
        os.umask(old)


if __name__ == "__main__":
    sys.exit(main())
