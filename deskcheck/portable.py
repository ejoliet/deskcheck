"""Verify the pinned upstream Lynis archive before unpacking a private, short-lived copy."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
import tempfile
import urllib.request
from http.client import HTTPException
from pathlib import Path, PurePosixPath

VERSION = "3.1.7"
# Published at https://cisofy.com/downloads/lynis/
DIGEST = "b5314a07fd85fa3ffc7da57b508f0108ec3280d84e4af823f805d95cbbc2428c"
FILENAME = f"lynis-{VERSION}.tar.gz"
URL = "https://downloads.cisofy.com/lynis/" + FILENAME
MAX_BYTES = 4 * 1024 * 1024


class EngineError(Exception):
    """Safe diagnostic for inclusion in the report."""


def verify(payload):
    if len(payload) > MAX_BYTES or hashlib.sha256(payload).hexdigest() != DIGEST:
        raise EngineError(
            "Lynis archive verification failed. Nothing was executed from the archive. "
            "Check the official checksum and your local cache before retrying."
        )
    return payload


def archive(folder: Path, allow_download: bool) -> bytes:
    path = folder / FILENAME
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as cached:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise EngineError("The Lynis cache entry is not a regular file.")
            return verify(cached.read(MAX_BYTES + 1))
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise EngineError("Cannot read the private Lynis cache. Check the state directory.") from exc
    if not allow_download:
        raise EngineError(
            "No installed or cached Lynis found. Rerun without --no-download to fetch it."
        )
    print(f"Downloading Lynis {VERSION} from CISOfy and verifying SHA-256…", flush=True)
    try:
        with urllib.request.urlopen(URL, timeout=25) as response:
            if not response.geturl().startswith("https://"):
                raise EngineError("Refused an insecure Lynis download redirect.")
            payload = verify(response.read(MAX_BYTES + 1))
    except (OSError, HTTPException) as exc:
        raise EngineError(
            "Lynis download failed. Check access to downloads.cisofy.com and retry."
        ) from exc

    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
        pending = Path(tmp.name)
        try:
            tmp.write(payload)
            tmp.flush()
            os.replace(pending, path)
        finally:
            pending.unlink(missing_ok=True)
    return payload


def prepare(folder: Path, work: Path, allow_download: bool) -> Path:
    """Unpack only the required regular files. Never restore links or archive permissions."""
    payload = archive(folder, allow_download)
    engine = work / "engine"
    engine.mkdir(mode=0o700)
    (engine / "plugins").mkdir(mode=0o700)
    remaining = 24 * 1024 * 1024
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as bundle:
            for item in bundle:
                name = PurePosixPath(item.name)
                if not item.isfile() or name.parts[:1] != ("lynis",) or ".." in name.parts:
                    continue
                rel = name.relative_to("lynis")
                if rel.as_posix() not in ("lynis", "default.prf") and rel.parts[:1] not in (
                    ("include",),
                    ("db",),
                ):
                    continue
                remaining -= item.size
                if remaining < 0 or item.size < 0:
                    raise EngineError("The Lynis archive exceeds the unpacked size limit.")
                dest = engine / rel
                dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with bundle.extractfile(item) as source, dest.open("xb") as output:
                    output.write(source.read())
                dest.chmod(0o600)
        if not all((engine / f).is_file() for f in ("lynis", "default.prf", "include/functions")):
            raise EngineError("The Lynis archive is incomplete.")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise EngineError("Could not unpack the verified Lynis archive.") from exc
    return engine
