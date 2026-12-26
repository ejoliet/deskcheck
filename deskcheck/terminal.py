"""Plain-text summary for narrow terminals and SSH."""

import shutil
import textwrap
from collections import Counter


def summary(runs):
    current = runs[-1]
    rows = current["rows"]
    counts = Counter(row["status"] for row in rows)
    print(f"{current['os']} · {current['date']} · local coverage {current['coverage']}%")
    print(" · ".join(f"{counts[key]} {key}" for key in ("fail", "review", "unknown", "pass", "na")))
    scores = ["—" if run["score"] is None else str(run["score"]) for run in runs[-8:]]
    if len(scores) > 1:
        print("Recent scores (oldest first, coverage may vary):", " → ".join(scores))

    width = max(36, min(100, shutil.get_terminal_size().columns))
    for row in rows:
        if row["status"] not in ("fail", "review", "unknown"):
            continue
        print()
        title = f"[{row['status'].upper()} · {row['priority']}] {row['id']} {row['title']}"
        print(textwrap.fill(title, width))
        if row["note"]:
            print(textwrap.fill(row["note"], width))
        if row["status"] == "unknown":
            print("  Could not check. Verify manually before making changes.")
            fields = ("verify",)
        else:
            fields = ("why", "fix", "verify")
        for field in fields:
            if row[field]:
                print(
                    textwrap.fill(
                        f"{field.title()}: {row[field]}",
                        width,
                        initial_indent="  ",
                        subsequent_indent="    ",
                    )
                )
