"""Short-lived, single-snapshot sharing. No filesystem routes or public fallback."""

from __future__ import annotations

import hashlib
import io
import os
import platform
import re
import secrets
import selectors
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from contextlib import contextmanager, nullcontext
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer

VERSION = "2026.12.2"
# GitHub release asset digests (compressed on macOS), then Cloudflare's binary checksums.
# https://github.com/cloudflare/cloudflared/releases/tag/2026.12.2
ASSETS = {
    "linux-amd64": "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2",
    "linux-arm64": "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947",
    "darwin-amd64.tgz": "f64432dc7b116f78f70853900cc2bb2fd8bc2d9b38acd704b23dcdce2cacfa97",
    "darwin-arm64.tgz": "9a01239dc2fbdb1af4b7ea7230db612069ae2e6a2ca4466ee70e18b04b7156e3",
}
MAC_BINARIES = {
    "darwin-amd64.tgz": "9baf2bba0c2d8e7cf4e78e7a452cd69a045d4c02d4b46e2267d2bb8e5230bbe7",
    "darwin-arm64.tgz": "fc141a98e7ea45a691b9c5b72fde614b1e5f17bf4ae3e499084a8da6d6595082",
}
LIMIT = 64 * 1024 * 1024


def valid_email(value):
    label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    return bool(
        len(value) <= 254
        and not value.startswith("-")
        and re.fullmatch(
            rf"[a-zA-Z0-9_+%-]+(?:\.[a-zA-Z0-9_+%-]+)*@(?:{label}\.)+[a-zA-Z]{{2,63}}", value
        )
    )


def verify(asset, data):
    if hashlib.sha256(data).hexdigest() != ASSETS[asset]:
        raise ValueError("cloudflared checksum mismatch. Refusing to start.")
    if asset in MAC_BINARIES:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            item = archive.next()
            if not item or item.name != "cloudflared" or not item.isfile() or item.size > LIMIT:
                raise ValueError("Unexpected cloudflared archive.")
            with archive.extractfile(item) as stream:
                data = stream.read(LIMIT + 1)
        if hashlib.sha256(data).hexdigest() != MAC_BINARIES[asset]:
            raise ValueError("cloudflared binary checksum mismatch.")
    return data


def prepare(folder, work, allow_download):
    arch = {"x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine())
    asset = f"darwin-{arch}.tgz" if sys.platform == "darwin" else f"linux-{arch}"
    if asset not in ASSETS:
        raise ValueError("Tunnels support Intel 64-bit and Arm64 macOS and Linux.")
    name = "cloudflared-" + asset
    cache = folder / f"{VERSION}-{name}"
    try:
        fd = os.open(cache, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("Invalid cloudflared cache.")
            binary = verify(asset, stream.read(LIMIT + 1))
    except FileNotFoundError:
        if not allow_download:
            raise ValueError("No cached cloudflared. Rerun without --no-download.") from None
        url = f"https://github.com/cloudflare/cloudflared/releases/download/{VERSION}/{name}"
        print(f"Fetching cloudflared {VERSION} and verifying SHA-256…", flush=True)
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                if not response.geturl().startswith("https://"):
                    raise ValueError("Insecure cloudflared redirect.")
                data = response.read(LIMIT + 1)
        except (OSError, HTTPException) as exc:
            raise ValueError("Cannot download cloudflared from GitHub.") from exc
        binary = verify(asset, data)
        pending = work / "asset"
        pending.write_bytes(data)
        pending.replace(cache)
    exe = work / "cloudflared"
    exe.write_bytes(binary)
    exe.chmod(0o700)
    return exe


class LoopbackServer(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer resolves the host name, which can stall offline or over a VPN.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


def handler(report, route):
    payload = report.encode("utf-8")

    class Report(BaseHTTPRequestHandler):
        timeout = 5

        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path.partition("?")[0] != route:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)

    return Report


def protected_url(stream, timeout=45):
    """Do not start serving until the pinned client's OTP banner confirms one address."""
    end = time.monotonic() + timeout
    log = b""
    with selectors.DefaultSelector() as events:
        events.register(stream, selectors.EVENT_READ)
        while len(log) < 65536 and events.select(max(0, end - time.monotonic())):
            chunk = os.read(stream.fileno(), 4096)
            if not chunk:
                break
            log += chunk
            url = re.search(rb"https://[a-z0-9-]+\.trycloudflare\.com(?=\s)", log)
            if (
                url
                and b"Your protected quick Tunnel" in log
                and b"Authentication: One-Time PIN" in log
                and re.search(rb"Allowed recipients: 1 address\s+\|", log)
            ):
                return url.group().decode("ascii")
    raise ValueError(
        "Cloudflare did not confirm email protection. No report served. Check connectivity."
    )


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


@contextmanager
def tunnel(folder, origin, email, allow_download):
    if not valid_email(email):
        raise ValueError("Specify one email address.")
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp)
        exe = prepare(folder, work, allow_download)
        config = work / "config.yml"
        config.write_text("{}\n")
        args = [
            str(exe),
            "tunnel",
            "--config",
            str(config),
            "--no-autoupdate",
            "--url",
            origin,
            "--allowed-mail",
            email,
        ]
        with subprocess.Popen(
            args,
            cwd=work,
            env={"HOME": tmp, "PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as child:
            reader = None
            try:
                url = protected_url(child.stdout)

                # Drain without persisting logs, which can contain the address or URL.
                def drain():
                    while child.stdout.read(8192):
                        pass

                reader = threading.Thread(target=drain, daemon=True)
                reader.start()
                yield url, child
            finally:
                stop(child)
                if reader and reader.ident is not None:
                    reader.join()


@contextmanager
def sharing(report, folder, opts):
    route = "/" + secrets.token_urlsafe(24)
    with LoopbackServer(("127.0.0.1", 0), handler(report, route)) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        session = (
            tunnel(folder, origin, opts.email, not opts.no_download)
            if opts.tunnel
            else nullcontext((origin, None))
        )
        with session as (url, child):
            done = threading.Event()

            def run():
                deadline = time.monotonic() + opts.minutes * 60
                server.timeout = 0.5
                try:
                    while not done.is_set() and time.monotonic() < deadline:
                        if child and child.poll() is not None:
                            print("Tunnel disconnected.", file=sys.stderr, flush=True)
                            break
                        server.handle_request()
                finally:
                    server.server_close()
                    if child:
                        stop(child)
                    done.set()
                    print("Report sharing stopped.", flush=True)

            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            try:
                print(
                    f"Current audit only · expires in {opts.minutes} min · Ctrl-C to stop\n{url}{route}",
                    flush=True,
                )
                yield done
            finally:
                done.set()
                worker.join()
