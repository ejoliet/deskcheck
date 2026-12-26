"""A standalone report with a hash-pinned script and no network resources."""

import json
from base64 import b64encode
from hashlib import sha256
from importlib.resources import files

from . import VERSION


def render(runs, demo=False):
    folder = files("deskcheck")
    template = folder.joinpath("report.html").read_text(encoding="utf-8")
    js = folder.joinpath("report.js").read_text(encoding="utf-8")
    template = template.replace("@@SCRIPT@@", js)
    inline = template.split("<script>", 1)[1].split("</script>", 1)[0]
    digest = b64encode(sha256(inline.encode()).digest()).decode()
    data = json.dumps({"runs": runs, "demo": demo, "version": VERSION}, separators=(",", ":"))
    data = data.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    return template.replace("@@HASH@@", digest).replace("@@DATA@@", data)
