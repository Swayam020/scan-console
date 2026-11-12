// One script for every page, and it only enhances: with JS off the pages still work, the filter
// forms keep their submit button, tables simply are not sortable and a run page shows what the
// server wrote for it and no more.
document.documentElement.classList.remove("no-js");

// Mobile: the sidebar collapses behind this button.
const toggle = document.querySelector(".menu-toggle");
if (toggle) {
  toggle.addEventListener("click", () => {
    const open = toggle.getAttribute("aria-expanded") !== "true";
    toggle.setAttribute("aria-expanded", String(open));
    document.getElementById("sidebar").classList.toggle("open", open);
  });
}

// Filter selects apply themselves; the templates put the options in the URL so a filtered list
// is still a link someone can paste.
document.querySelectorAll("form[data-autosubmit]").forEach((f) => {
  f.querySelectorAll("select").forEach((s) => s.addEventListener("change", () => f.submit()));
});

// Sortable tables: click a column heading, click again to reverse. Empty values sort last.
document.querySelectorAll("table[data-sortable]").forEach((t) => {
  t.querySelectorAll("th[data-sort]").forEach((th) => {
    th.querySelector(".sort").addEventListener("click", () => {
      const col = [...th.parentNode.children].indexOf(th);
      const dir = th.getAttribute("aria-sort") === "ascending" ? -1 : 1;
      t.querySelectorAll("th[aria-sort]").forEach((h) => h.removeAttribute("aria-sort"));
      th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending");
      const body = t.tBodies[0];
      const rows = [...body.rows].filter((r) => !r.querySelector(".empty"));
      const key = (r) => (r.cells[col].dataset.value ?? r.cells[col].textContent).trim();
      const numeric = th.dataset.sort === "number";
      rows.sort((a, b) => {
        const x = key(a), y = key(b);
        if (!x || !y) return x ? -1 : y ? 1 : 0;
        return dir * (numeric ? parseFloat(x) - parseFloat(y) : x.localeCompare(y, undefined, { numeric: true }));
      });
      rows.forEach((r) => body.appendChild(r));
    });
  });
});

// The run page's live poller, for a run whose page says it is running: every 2 s, patch the
// stage rows, the elapsed clock and the log tail from GET /runs/{site}/{run_id}/status, and once
// the run is no longer running hand the page back to the server — the finished page (summary,
// downloads, no Stop button) is the one the server renders, not one a script improvised.
//
// STAGE_LABELS and LIGHTS mirror the maps in app/views.py: the status JSON carries bare state
// words, and the markup below was rendered from those same maps, so a polled row looks exactly
// like a rendered one.
const STAGE_LABELS = {queued: "Queued", running: "Running", done: "Done", skipped: "Skipped",
                      failed: "Failed", stopped: "Stopped"};
const LIGHTS = {queued: "idle", running: "busy", done: "ok", skipped: "idle", failed: "bad",
                stopped: "idle", interrupted: "idle"};

const run = document.querySelector('#run[data-run-state="running"]');
if (run) {
  const base = `/runs/${run.dataset.site}/${run.dataset.runId}`;
  const tail = document.querySelector(".log-tail");
  const clock = document.querySelector(".elapsed");
  const clockText = (secs) => `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
  const countsText = (counts) =>
    Object.entries(counts || {}).map(([key, value]) => `${key} ${value}`).join(" · ");
  const patch = (row, stage) => {
    row.querySelector(".state").textContent = STAGE_LABELS[stage.state] || stage.state;
    row.querySelector(".light").className = `light light-${LIGHTS[stage.state] || "idle"}`;
    row.querySelector(".reason").textContent = stage.reason || "";
    row.querySelector(".counts").textContent = countsText(stage.counts);
    const bar = row.querySelector(".stage-bar");
    if (bar) bar.dataset.state = stage.state;      // style.css colours and fills the bar from this
  };
  const poll = async () => {
    try {
      const resp = await fetch(`${base}/status`);
      if (!resp.ok) throw new Error(`status ${resp.status}`);
      const status = await resp.json();
      const stages = status.stages || {};
      for (const row of document.querySelectorAll("tr[data-stage]")) {
        const stage = stages[row.dataset.stage];
        if (stage) patch(row, stage);              // a stage this run has no row for: leave it
      }
      if (clock && status.elapsed_s !== null) clock.textContent = clockText(status.elapsed_s);
      if (tail) {
        tail.textContent = status.log_tail || "";
        tail.scrollTop = tail.scrollHeight;        // stay pinned to the newest line
      }
      if (status.state !== "running") { location.reload(); return; }
    } catch (err) {
      console.warn("run status poll failed:", err);   // a lost poll changes nothing: keep asking
    }
    setTimeout(poll, 2000);
  };
  poll();
}
