"""Exercise the first-run and cached paths with a small synthetic Lynis archive."""

import hashlib
import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deskcheck import lynis, portable


class Download(io.BytesIO):
    def geturl(self):
        return portable.URL


def fixture():
    script = b"""set -eu
test "$1" = audit && test "$2" = system && test "$3" = --usecwd || exit 2
test -d plugins && test -f include/functions || exit 3
while [ "$1" != --report-file ]; do shift; done
printf 'lynis_version=3.1.7\\nlynis_tests_done=35\\nreport_datetime_end=done\\nhardening_index=85\\n' > "$2"
"""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, content in [
            ("lynis/lynis", script),
            ("lynis/default.prf", b""),
            ("lynis/include/functions", b""),
            ("lynis/db/../../outside", b"unexpected"),
            ("lynis/extras/ignored", b"ignored"),
        ]:
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            tar.addfile(entry, io.BytesIO(content))
        link = tarfile.TarInfo("lynis/db/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "other"
        tar.addfile(link)
    return buffer.getvalue()


class PortableTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.cached = self.folder / portable.FILENAME
        self.body = fixture()
        for item in (
            patch.object(portable, "DIGEST", hashlib.sha256(self.body).hexdigest()),
            patch("deskcheck.lynis.shutil.which", return_value=None),
        ):
            item.start()
            self.addCleanup(item.stop)

    def test_auto_download_then_cached_without_network(self):
        with patch("urllib.request.urlopen", return_value=Download(self.body)) as fetch:
            for enabled in (True, False):
                engine, _ = lynis.run(10, cache_dir=self.folder, allow_download=enabled)
                self.assertEqual(engine["index"], 85, engine)
            fetch.assert_called_once_with(portable.URL, timeout=25)
        self.assertEqual(self.cached.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.cached.read_bytes(), self.body)

    def test_refuse_invalid_archive_before_execution(self):
        with (
            patch("urllib.request.urlopen", return_value=Download(b"bad")),
            patch("subprocess.Popen") as proc,
        ):
            engine, _ = lynis.run(cache_dir=self.folder)
            self.assertIn("verification failed", engine["error"])
            self.assertFalse(self.cached.exists())
            proc.assert_not_called()

    def test_verify_cache_on_every_run(self):
        self.cached.write_bytes(b"changed")
        with patch("urllib.request.urlopen") as fetch, patch("subprocess.Popen") as proc:
            engine, _ = lynis.run(cache_dir=self.folder)
            self.assertIsNone(engine["index"])
            fetch.assert_not_called()
            proc.assert_not_called()

    def test_refuse_cache_symlink(self):
        (self.folder / "old").write_bytes(self.body)
        self.cached.symlink_to("old")
        with self.assertRaises(portable.EngineError):
            portable.archive(self.folder, True)

    def test_no_download_means_no_requests(self):
        with patch("urllib.request.urlopen") as fetch:
            engine, _ = lynis.run(cache_dir=self.folder, allow_download=False)
            self.assertIn("--no-download", engine["error"])
            fetch.assert_not_called()

    def test_transport_error_is_handled(self):
        with patch("urllib.request.urlopen", side_effect=TimeoutError("sensitive detail")):
            engine, _ = lynis.run(cache_dir=self.folder)
            self.assertIsNone(engine["index"])
            self.assertNotIn("sensitive detail", engine["error"])

    def test_reject_plain_http_redirect(self):
        response = Download(self.body)
        with (
            patch.object(response, "geturl", return_value="http://example.invalid/"),
            patch("urllib.request.urlopen", return_value=response),
        ):
            with self.assertRaises(portable.EngineError):
                portable.archive(self.folder, True)

    def test_only_unpack_regular_files_inside_private_folder(self):
        self.cached.write_bytes(self.body)
        work = portable.prepare(self.folder, self.folder, False)
        self.assertFalse((self.folder / "outside").exists())
        self.assertFalse(os.path.lexists(work / "db/link"))
        self.assertFalse((work / "extras").exists())
        self.assertEqual((work / "lynis").stat().st_mode & 0o777, 0o600)

    def test_installed_engine_does_not_download(self):
        with patch("urllib.request.urlopen") as fetch:
            lynis.run(executable="/usr/bin/false", cache_dir=self.folder)
            fetch.assert_not_called()
