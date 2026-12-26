"""Build a deterministic, executable source ZIP from allowlisted project files."""

import stat
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
inputs = [
    "__main__.py",
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "pyproject.toml",
    ".gitignore",
    "deskcheck/*.py",
    "deskcheck/report.html",
    "deskcheck/report.js",
    "tests/*.py",
    "scripts/*.py",
    ".github/workflows/*.yml",
]
files = sorted(path for pattern in inputs for path in ROOT.glob(pattern))
version = (ROOT / "deskcheck" / "__init__.py").read_text().split('VERSION = "')[1].split('"')[0]
dest = ROOT / "dist" / f"Deskcheck-{version}.zip"
dest.parent.mkdir(exist_ok=True)
with zipfile.ZipFile(dest, "w") as archive:
    for path in files:
        info = zipfile.ZipInfo(path.relative_to(ROOT).as_posix(), date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = (stat.S_IFREG | 0o644) << 16
        archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
print(dest)
