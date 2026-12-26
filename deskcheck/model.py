"""Only structured, non-identifying results cross the reporting boundary."""

from collections import Counter
from dataclasses import asdict, dataclass
from math import floor


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    title: str
    priority: str
    why: str
    fix: str
    verify: str
    source: str = "Deskcheck"

    def result(self, status, note="", count=None):
        assert status in ("fail", "pass", "review", "unknown", "na")
        weight = 0
        if self.source == "Deskcheck" and status in ("pass", "fail", "unknown"):
            weight = {"High": 5, "Medium": 3, "Low": 1}[self.priority]
        return {**asdict(self), "status": status, "weight": weight, "note": note, "count": count}


def scores(rows, index):
    """Keep missing information visible. Never infer an index from warnings."""
    points = Counter()
    for row in rows:
        points[row["status"]] += row["weight"]
    total = sum(points.values())
    measured = total - points["unknown"]
    earned = points["pass"]
    coverage = round(100 * measured / total, 1) if total else 0
    local = floor(100 * earned / total + 0.5) if measured else None
    score = None
    if index is not None and measured and measured * 4 >= total * 3:
        score = floor((index + 100 * earned / total) / 2 + 0.5)
    return dict(
        score=score,
        local=local,
        coverage=coverage,
        earned=earned,
        possible=total,
        unknown=points["unknown"],
    )


def snapshot(rows, lynis, os_name, when):
    ranks = {"fail": 0, "review": 1, "unknown": 2, "pass": 3, "na": 4}
    priority = {"High": 0, "Medium": 1, "Low": 2}
    rows = sorted(rows, key=lambda r: (ranks[r["status"]], priority[r["priority"]], r["id"]))
    return {"date": when, "os": os_name, "lynis": lynis, "rows": rows, **scores(rows, lynis["index"])}
