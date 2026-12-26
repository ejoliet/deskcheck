"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const { runs, demo, version } = JSON.parse($("data").textContent);
  let selected = runs.length - 1,
    metric = "score",
    tab = "open";
  const esc = (s) =>
    String(s).replace(
      /[&<>"']/g,
      (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
    );
  const display = (x) => (x == null ? "—" : x);
  const when = (r, short = false) =>
    new Date(r.date).toLocaleString(
      "en-US",
      short
        ? { month: "short", day: "numeric" }
        : {
            month: "short",
            day: "numeric",
            year: "numeric",
            hour: "numeric",
            minute: "2-digit",
            second: "2-digit",
          },
    );
  const count = (r, k) => r.rows.filter((x) => x.status === k).length;
  const active = (x) => ["fail", "review", "unknown"].includes(x.status);
  const names = { fail: "Fix", review: "Review", unknown: "Unknown", pass: "Passed", na: "Absent" };
  const point = (r) => (metric === "index" ? r.lynis.index : r[metric]);
  const series = { score: "Overall", index: "Lynis", local: "Local" };
  const coverageKey = (r) =>
    JSON.stringify([
      r.os,
      r.lynis.version,
      r.lynis.tests,
      r.rows
        .filter((x) => x.weight)
        .map((x) => x.id + "/" + x.weight + (x.status === "unknown" ? "?" : ""))
        .sort(),
    ]);
  $("sample").hidden = !demo;
  $("version").textContent = "v" + version;
  $("run").replaceChildren(
    ...runs.map((r, i) => new Option(when(r) + (i === runs.length - 1 ? " · Latest" : ""), i)).reverse(),
  );
  const categories = [...new Set(runs.flatMap((r) => r.rows.map((x) => x.category)))].sort();
  $("category").replaceChildren(
    new Option("All categories", ""),
    ...categories.map((n) => new Option(n, n)),
  );
  function pressed(group, attr, value) {
    for (const btn of $(group).querySelectorAll("button"))
      btn.setAttribute("aria-pressed", String(btn.dataset[attr] === value));
  }
  function draw() {
    const W = Math.max(235, $("plot").clientWidth),
      H = 162,
      left = 35,
      right = W - 19,
      top = 13,
      base = 134;
    const values = runs.map(point),
      n = values.length;
    const x = (i) => (n === 1 ? (left + right) / 2 : left + (i * (right - left)) / (n - 1)),
      y = (v) => base - ((base - top) * v) / 100;
    let svg =
      '<svg role="group" aria-label="Audit scores in chronological order" viewBox="0 0 ' +
      W +
      " " +
      H +
      '"><defs><linearGradient id="tint" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#2dbb93" stop-opacity=".26"/><stop offset="1" stop-color="#2dbb93" stop-opacity=".015"/></linearGradient></defs>';
    for (const v of [0, 25, 50, 75, 100]) {
      svg +=
        '<path d="M' +
        left +
        " " +
        y(v) +
        "H" +
        right +
        '" stroke="#dce7e3" stroke-dasharray="3 4"/><text text-anchor="end" x="' +
        (left - 9) +
        '" y="' +
        (y(v) + 4) +
        '" fill="#647977" font-size="11">' +
        v +
        "</text>";
    }
    const skip = Math.max(1, Math.ceil((n - 1) / Math.max(1, Math.floor((right - left) / 63))));
    values.forEach((v, i) => {
      if (i !== n - 1 && (i % skip !== 0 || n - 1 - i < skip * 0.65)) return;
      svg +=
        '<text x="' +
        x(i) +
        '" y="156" text-anchor="middle" font-size="11" fill="#536c69">' +
        esc(when(runs[i], true)) +
        "</text>";
    });
    let group = [];
    values.forEach((v, i) => {
      if (v == null) return;
      group.push(i);
      if (values[i + 1] != null) return;
      const line = group.map((j) => x(j) + " " + y(values[j])).join(" L");
      svg +=
        '<path d="M' +
        line +
        " L" +
        x(i) +
        " " +
        base +
        " H" +
        x(group[0]) +
        ' Z" fill="url(#tint)"/><path d="M' +
        line +
        '" stroke="#087e64" stroke-width="2.8" fill="none" stroke-linejoin="round"/>';
      group = [];
    });
    svg +=
      '<path d="M' + x(selected) + " " + top + "V" + base + '" stroke="#98aaa8" stroke-dasharray="3 4"/>';
    values.forEach((v, i) => {
      const cx = x(i),
        cy = v == null ? base : y(v);
      const label = when(runs[i]) + " · " + series[metric] + " " + display(v);
      svg +=
        '<g class="point" data-i="' +
        i +
        '" tabindex="0" role="button" aria-label="' +
        esc(label) +
        '" transform="translate(' +
        cx +
        " " +
        cy +
        ')"><circle class="halo" r="10" fill="#85dbbe" opacity="' +
        (i === selected ? 0.45 : 0) +
        '"/><circle r="' +
        (i === selected ? 5.5 : n > 20 ? 2.6 : 4) +
        '" stroke="' +
        (v == null ? "#9da9a7" : "#087e64") +
        '" stroke-width="2" fill="' +
        (i === selected && v != null ? "#087e64" : "white") +
        '"/><circle r="' +
        Math.min(13, (right - left) / Math.max(1, 2 * (n - 1))) +
        '" fill="transparent"/></g>';
    });
    $("plot").innerHTML = svg + "</svg>";
    const help = () => {
      $("hint").textContent =
        n === 1
          ? "Run another audit to see changes over time."
          : "Select a point to inspect that audit." +
            (values.includes(null) ? " Hollow points at zero include unavailable scores." : "");
    };
    help();
    for (const p of $("plot").querySelectorAll(".point")) {
      const i = Number(p.dataset.i);
      const show = () => {
        $("hint").textContent = p.getAttribute("aria-label");
      };
      p.onmouseenter = p.onfocus = show;
      p.onmouseleave = p.onblur = help;
      p.onclick = () => choose(i);
      p.onkeydown = (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          choose(i);
          $("plot").querySelectorAll(".point")[i].focus();
        }
      };
    }
  }
  function summary() {
    const r = runs[selected],
      prev = runs[selected - 1],
      comparable = prev && coverageKey(r) === coverageKey(prev);
    const d = prev && r.score != null && prev.score != null && comparable ? r.score - prev.score : null;
    const text =
      d == null
        ? r.score == null
          ? "Incomplete"
          : prev
            ? "New baseline"
            : "First audit"
        : d === 0
          ? "No change"
          : (d > 0 ? "+" : "") + d + (Math.abs(d) === 1 ? " point" : " points");
    $("machine").textContent = r.os;
    $("runcount").textContent = runs.length + (runs.length === 1 ? " saved audit" : " saved audits");
    $("run").value = selected;
    $("lynis").textContent = display(r.lynis.index);
    $("local").textContent = display(r.local);
    $("score").innerHTML =
      '<div class="ring"><svg viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="54" stroke="#3a625c" stroke-width="8" fill="none"/><circle cx="60" cy="60" r="54" stroke="#8cf4c6" stroke-width="8" fill="none" stroke-linecap="round" pathLength="100" stroke-dasharray="' +
      Number(r.score || 0) +
      ' 100" transform="rotate(-90 60 60)"/></svg><div><b>' +
      esc(display(r.score)) +
      '</b><span class="small">out of 100</span></div></div><div><div class="delta ' +
      (d < 0 ? "loss" : "") +
      '">' +
      esc(text) +
      '</div><div class="small">' +
      (d == null
        ? prev && !comparable
          ? "Coverage changed"
          : "Configuration audit"
        : "since previous audit") +
      '</div><div class="small" style="margin-top:10px">' +
      esc(r.coverage) +
      "% local coverage</div></div>";
    const warnings = [];
    if (r.lynis.error) warnings.push(r.lynis.error);
    if (r.coverage < 75)
      warnings.push("Less than 75% of the local weight was measured. The combined score is unavailable.");
    if (prev && !comparable)
      warnings.push(
        "The operating system, Lynis version or check coverage changed. Compare individual findings before comparing scores.",
      );
    $("notice").textContent = warnings.join(" ");
    $("counts").innerHTML =
      [
        ["fail", "#c55640", "to fix"],
        ["review", "#d79526", "to review"],
        ["pass", "#158369", "passed"],
        ["unknown", "#8193a4", "unknown"],
        ["na", "#adbab7", "absent"],
      ]
        .map(
          ([key, color, label]) =>
            '<span><i class="disc" style="background:' +
            color +
            '"></i><b>' +
            count(r, key) +
            "</b> " +
            label +
            "</span>",
        )
        .join("") +
      '<span class="engine">' +
      (r.lynis.version
        ? "<b>Lynis " + esc(r.lynis.version) + "</b> · " + esc(r.lynis.tests) + " tests"
        : "Lynis unavailable") +
      "</span>";
    $("math").innerHTML =
      "<p>Deskcheck averages the Lynis hardening index and local checks with equal weight, then rounds to the nearest integer.</p><p><b>Local checks</b> earned " +
      esc(r.earned) +
      " of " +
      esc(r.possible) +
      " weighted points. High priority is worth 5, medium 3 and low 1. Passing earns the full weight. Failed and unavailable scored checks earn zero.</p><p>Local coverage is the share of applicable weight measured. Unknown weight is " +
      esc(r.unknown) +
      ". Below 75% coverage or without a valid Lynis result, the combined score is withheld.</p><p>Advisory reviews and absent files carry no weight. Lynis findings count only through its index. Repeated findings are grouped by test ID and type.</p><p>Compare runs with similar coverage. A high score can coexist with a serious finding.</p>";
    pressed("metrics", "metric", metric);
    draw();
  }
  function changes() {
    if (selected === 0) return [];
    const current = runs[selected],
      before = runs[selected - 1];
    const old = new Map(before.rows.map((x) => [x.id, x]));
    const result = [];
    for (const row of current.rows) {
      const was = old.get(row.id);
      old.delete(row.id);
      if (was && was.status === row.status && was.count === row.count && was.note === row.note) continue;
      if (!was && !active(row)) continue;
      const text = was ? names[was.status] + " → " + names[row.status] : "New";
      result.push({ ...row, change: was && was.status === row.status ? "Updated" : text });
    }
    for (const row of old.values()) {
      if (active(row))
        result.push({
          ...row,
          change: "Unreported",
          status: "na",
          note: "Previously flagged. The current audit did not report this test. Verify the change manually.",
        });
    }
    return result;
  }
  function entry(row) {
    const action = active(row),
      unknown = row.status === "unknown",
      prior = row.change === "Unreported";
    const title =
      action && !unknown ? row.priority : row.status === "pass" ? "Pass" : unknown ? "Check" : "—";
    const color =
      action && !unknown ? row.priority.toLowerCase() : row.status === "pass" ? "pass" : "off";
    const label = row.change || names[row.status];
    const detail =
      row.status === "pass"
        ? "The observed setting passed this check within its documented scope."
        : unknown
          ? "Deskcheck could not verify this check. A skipped file, unsupported format, missing utility or restricted permission can cause this. Review the setting manually."
          : row.status === "na" && !prior
            ? "No matching item was found in the inspected locations."
            : row.why;
    const note = [row.note, row.count > 1 ? row.count + " matches" : ""].filter(Boolean).join(" · ");
    const guidance =
      action && !unknown
        ? "<h3>" +
          (row.status === "review" ? "What to review" : "Recommended fix") +
          "</h3><p>" +
          esc(row.fix) +
          "</p>"
        : "";
    return (
      '<details class="entry"><summary class="grid"><span class="badge ' +
      esc(color) +
      '">' +
      esc(title) +
      '</span><span class="name">' +
      esc(row.title) +
      '</span><span class="category">' +
      esc(row.category) +
      '</span><span class="id mono">' +
      esc(row.id) +
      '</span><span class="state ' +
      esc(row.status) +
      '">' +
      esc(label) +
      '</span><svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7"><path d="m5 3 5 5-5 5"/></svg></summary><div class="expand">' +
      (note ? '<div class="evidence">' + esc(note) + "</div>" : "") +
      "<p>" +
      esc(detail) +
      "</p>" +
      guidance +
      "<h3>How to verify</h3><p>" +
      esc(row.verify) +
      '</p><div class="small">' +
      esc(row.id) +
      " · " +
      esc(row.source) +
      " · " +
      (row.source === "Lynis"
        ? "Included in the Lynis index"
        : row.weight
          ? esc(row.weight) + " possible local points"
          : "Unscored") +
      "</div></div></details>"
    );
  }
  function list() {
    const r = runs[selected],
      sets = { open: r.rows.filter(active), all: r.rows, changes: changes() };
    pressed("tabs", "tab", tab);
    for (const button of $("tabs").querySelectorAll("button"))
      button.querySelector("span").textContent = sets[button.dataset.tab].length;
    const q = $("query").value.toLowerCase().trim(),
      cat = $("category").value,
      priority = $("severity").value;
    const rows = sets[tab].filter(
      (x) =>
        (!cat || x.category === cat) &&
        (!priority || x.priority === priority) &&
        [x.title, x.category, x.id, x.source, x.note, x.fix, names[x.status]]
          .join(" ")
          .toLowerCase()
          .includes(q),
    );
    const captions = {
      open: "Start with high priority findings. Expand any row for guidance.",
      all: "Includes absent settings and unscored reviews.",
      changes: selected
        ? "Compared with " + when(runs[selected - 1]) + "."
        : "No earlier audit for comparison.",
    };
    $("context").textContent =
      rows.length === sets[tab].length
        ? captions[tab]
        : rows.length + " of " + sets[tab].length + " shown";
    const empty = sets[tab].length
      ? "No matches. Clear your search or filters."
      : tab === "changes"
        ? selected
          ? "No changes in reported findings."
          : "Run a second audit to compare findings."
        : "No open items in the completed checks.";
    $("findings").innerHTML = rows.map(entry).join("") || '<div class="empty">' + empty + "</div>";
    $("expand").textContent = "Expand all";
    $("expand").disabled = !rows.length;
  }
  function choose(i) {
    selected = i;
    summary();
    list();
  }
  $("run").onchange = (e) => choose(Number(e.target.value));
  $("query").oninput = list;
  $("category").onchange = $("severity").onchange = list;
  for (const btn of $("metrics").querySelectorAll("button"))
    btn.onclick = () => {
      metric = btn.dataset.metric;
      summary();
    };
  for (const btn of $("tabs").querySelectorAll("button"))
    btn.onclick = () => {
      tab = btn.dataset.tab;
      list();
    };
  $("expand").onclick = () => {
    const open = $("expand").textContent === "Expand all";
    for (const el of document.querySelectorAll(".entry")) el.open = open;
    $("expand").textContent = open ? "Collapse all" : "Expand all";
  };
  $("method").onclick = () => $("details").showModal();
  $("print").onclick = () => window.print();
  let wasOpen = [];
  window.addEventListener("beforeprint", () => {
    wasOpen = [...document.querySelectorAll(".entry:not([open])")];
    for (const row of wasOpen) row.open = true;
  });
  window.addEventListener("afterprint", () => {
    for (const row of wasOpen) row.open = false;
  });
  window.addEventListener("resize", draw);
  choose(selected);
})();
