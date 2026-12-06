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

// The run page's live poller, for a run whose page says it is going — running, or `starting`,
// which is what the server reports for a run it launched before run.json exists: every 2 s, patch
// the stage rows, the elapsed clock and the log tail from GET /runs/{site}/{run_id}/status, and
// once there is nothing left to patch — the run finished, or its page was rendered with no
// run.json at all — hand the page back to the server. The page the server renders (stage rows,
// summary, downloads, no Stop button) is the one worth showing, not one a script improvised.
//
// STAGE_LABELS and LIGHTS mirror the maps in app/views.py: the status JSON carries bare state
// words, and the markup below was rendered from those same maps, so a polled row looks exactly
// like a rendered one.
const STAGE_LABELS = {queued: "Queued", running: "Running", done: "Done", skipped: "Skipped",
                      partial: "Partial", failed: "Failed", stopped: "Stopped", interrupted: "Interrupted"};
// NEXT 351: a step the site's settings leave out (scanengine/area_words.py CONFIGURED_OFF's keys, the stage's WHOLE reason) is
// "Not part of this scan", never "Skipped" (app/views.py CONFIGURED_LABEL; tests/test_next351_nosiem_words.py ties them)
const CONFIGURED_OFF = ["site has no SIEM configured"];
const CONFIGURED_LABEL = "Not part of this scan";
const offStage = (s) => s.state === "skipped" && CONFIGURED_OFF.includes(s.reason);
const stageLabel = (s) => (offStage(s) ? CONFIGURED_LABEL : STAGE_LABELS[s.state] || s.state);
const LIGHTS = {queued: "idle", running: "busy", done: "ok", skipped: "idle", partial: "warn", failed: "bad",
                stopped: "idle", interrupted: "idle"};

const LIVE = ["running", "starting"];            // a run that has no final state yet, run.json or not
const run = document.querySelector('#run[data-run-state="running"], #run[data-run-state="starting"]');
if (run) {
  // data-run-state is the hook this poller looks for and stays "running" for a starting run;
  // data-run-rendered-state is the honest word, so a starting page can tell when it is out of date.
  const pageState = run.dataset.runRenderedState || run.dataset.runState;
  const base = `/runs/${run.dataset.site}/${run.dataset.runId}`;
  const tail = document.querySelector(".log-tail");
  const clocks = document.querySelectorAll(".elapsed");   // the summary strip and the facts list
  const done = document.querySelector(".stages-done");
  const note = document.querySelector(".stages-note");
  const meter = document.querySelector(".stages-meter");
  const clockText = (secs) => `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
  const plural = (n, word) => `${n} ${n === 1 ? word : `${word}s`}`;   // mirrors scanengine/text.py
  // What a stage's counts read as, in the same words the server wrote them in (views.counts_text):
  // a key spoken as words, and a zero of the loss kinds left out — a stage that lost nothing has
  // nothing to say, and "unparsed 0" on every row is the noise that made this a rule.
  const QUIET_COUNTS = ["unparsed", "errors", "dropped", "rule_errors"];
  // estimate_s / actual_s are the stage's own times (Z0): "estimate 2 min · took 3 min", the same
  // words as app/views.py counts_text.
  const TIME_COUNTS = {estimate_s: "estimate", actual_s: "took"};
  const durationText = (seconds) => {
    seconds = Math.floor(seconds);
    if (seconds < 60) return `${seconds} s`;
    const minutes = Math.floor((seconds + 30) / 60);
    if (minutes < 60) return `${minutes} min`;
    return minutes % 60 ? `${Math.floor(minutes / 60)} h ${minutes % 60} min` : `${minutes / 60} h`;
  };
  // run.json keeps these, the page does not print them (scanengine/run.py COUNTS_NOT_SHOWN, the
  // same tuple app/views.py uses; tests/test_z0_leftovers.py ties the two): the
  // auto_fragile_fallback address list (Z3) shows as auto_fragile_fallback_count instead
  const HIDDEN_COUNTS = ["estimate_basis", "auto_fragile_fallback", "estimate_extra_error", "gave_up_hosts",
                         "give_up_stopped",    // NEXT 440: the budget's per-socket rows
                         "vmsa_refused", "finished", "not_finished", "cache_checked", "cache_not_answering",   // NEXT 301 r2
                         "templates_version", "templates_installed",   // NEXT 355: the report's method line says them
                         "template_safety",    // NEXT 352: per-rule map; template_safety_entries is shown
                         "raw_scrub_failed",   // NEXT 388(b): the report's method line says it
                         // NEXT 513: the vulns stage's internal time split (Stage times shows estimate/took);
                         // NEXT 514: the scanner load at a stage start (section 7's scanner-load line says them)
                         "inventory_build_s", "lookup_s", "load_1m", "load_5m", "load_15m", "load_cores"];
  // NEXT 335: the web stage's raw result lines (`findings`) give way to `checks` (one per device, port and check) where a run
  // records both (scanengine/run.py GROUPED_COUNTS, the same map app/views.py reads; tests/test_next335_web_group.py ties them)
  const GROUPED_COUNTS = {findings: "checks"};
  // M6b-win (the winreg stage): the same words as app/views.py COUNT_WORDS ("access denied 2"),
  // each as [one, many] so the noun agrees with the count. Only the winreg row speaks them (r2 nit 10).
  const WINREG_STAGE = "winreg";
  const COUNT_WORDS = {approved: ["approved host", "approved hosts"],
    attempted: ["host tried", "hosts tried"], ok: ["host read", "hosts read"],
    fragile_skipped: ["fragile host skipped", "fragile hosts skipped"],
    not_windows: ["non-Windows host skipped", "non-Windows hosts skipped"],
    not_tried: ["host not tried", "hosts not tried"],
    remote_registry_started: ["remote registry started", "remote registries started"],
    remote_registry_not_restored: ["remote registry not restored", "remote registries not restored"],
    remote_registry_unknown: ["remote registry state unknown", "remote registry states unknown"],
    failed_auth_failed: ["authentication failure", "authentication failures"],
    failed_access_denied: ["access denied", "access denied"],
    failed_no_remote_registry: ["remote registry absent", "remote registries absent"],
    failed_smb_unreachable: ["SMB unreachable", "SMB unreachable"],
    failed_timeout: ["timed out", "timed out"], failed_other: ["other failure", "other failures"]};
  const countsText = (counts, stage) => Object.entries(counts || {})
    .filter(([key, value]) => !HIDDEN_COUNTS.includes(key)
      && !(key in GROUPED_COUNTS && GROUPED_COUNTS[key] in (counts || {}))
      && (value || !QUIET_COUNTS.some((end) => key.endsWith(end))))
    .map(([key, value]) => (key in TIME_COUNTS && typeof value === "number")
      ? `${TIME_COUNTS[key]} ${durationText(value)}`
      : (stage === WINREG_STAGE && key in COUNT_WORDS
        ? `${COUNT_WORDS[key][value === 1 ? 0 : 1]} ${value}`
        : `${key.replace(/_/g, " ")} ${value}`))
    .join(" · ");
  // The running step's own estimate (P2 §7.4, status.progress): a percent only when the server sent one, never past
  // its estimate (then the step "is taking longer than estimated", no figure), nothing when it sent neither.
  const progressText = (p) => {
    if (!p) return "";
    if (p.step_over === true) return "this step is taking longer than estimated";
    if (p.step_pct !== null && p.step_pct !== undefined) return p.step_pct === 0 ? "this step has just started" : `this step about ${p.step_pct}% (estimate)`;   // one spelling, never "about 0 %"
    return "";
  };
  const patch = (row, stage) => {
    row.querySelector(".state").textContent = stageLabel(stage);
    row.querySelector(".light").className = `light light-${LIGHTS[stage.state] || "idle"}`;
    row.querySelector(".reason").textContent = stage.reason || "";
    row.querySelector(".counts").textContent = countsText(stage.counts, row.dataset.stage);
    const bar = row.querySelector(".stage-bar");
    if (bar) bar.dataset.state = stage.state;      // style.css colours and fills the bar from this
  };
  const poll = async () => {
    try {
      const resp = await fetch(`${base}/status`);
      if (!resp.ok) throw new Error(`status ${resp.status}`);
      const status = await resp.json();
      const stages = status.stages || {};
      // SAFETY NEXT 205: an ended run's leftover running stage (a dead engine wrote no end) reads as the server words it
      // (web_runs._stage_rows): interrupted, never "Running" with the busy light; rows and track alike
      const seen = (st) => (st && st.state === "running" && !LIVE.includes(status.state) ? {...st, state: "interrupted"} : st);
      // The run page's Stop (loopback only: app/static_analyst/scan/runstop.js) reads `status.own` from here; this
      // file never names the stop route, so it stays one the LAN console can serve (P3 pinned 9).
      run.runStatus = status;
      run.dispatchEvent(new CustomEvent("run-status", { detail: status }));
      let estimated = false;                       // the first running row only: the one the estimate is of
      for (const row of document.querySelectorAll("tr[data-stage]")) {
        const shown = seen(stages[row.dataset.stage]);
        if (shown) patch(row, shown);              // a stage this run has no row for: leave it
        const est = row.querySelector(".step-est");
        if (est) {
          const mine = Boolean(shown) && shown.state === "running" && !estimated;
          est.textContent = mine ? progressText(status.progress) : "";
          estimated = estimated || mine;
        }
      }
      // The progress track: one segment per stage, coloured by style.css from data-state.
      for (const seg of document.querySelectorAll("[data-track-stage]")) {
        const stage = seen(stages[seg.dataset.trackStage]);
        if (!stage) continue;
        seg.dataset.state = stage.state;
        const bar = seg.querySelector(".stage-bar");
        if (bar) bar.dataset.state = stage.state;
        const when = seg.querySelector(".when");
        if (when) when.textContent = stageLabel(stage);
      }
      const all = Object.values(stages);
      if (all.length) {
        // Finished as the page counts it: a stage the engine skipped on purpose reached its end, a
        // failed or a still-running one did not. The sub-line says what the count cannot.
        const finished = all.filter((s) => ["done", "skipped", "partial"].includes(s.state)).length;
        const parts = [];
        const skipped = all.filter((s) => s.state === "skipped" && !offStage(s)).length;
        const off = all.filter(offStage).length;
        const failed = all.filter((s) => s.state === "failed").length;
        const partial = all.filter((s) => s.state === "partial").length;
        if (skipped) parts.push(`${plural(skipped, "stage")} skipped`);
        if (off) parts.push(`${plural(off, "stage")} not part of this scan`);
        if (failed) parts.push(`${plural(failed, "stage")} failed`);
        if (partial) parts.push(`${plural(partial, "stage")} partial`);
        if (done) done.textContent = finished;
        if (meter) meter.style.width = `${Math.round((100 * finished) / all.length)}%`;
        if (note) note.textContent = parts.join(" · ") || "none skipped or failed";
      }
      if (status.elapsed_s !== null && status.elapsed_s !== undefined) {
        clocks.forEach((c) => { c.textContent = clockText(status.elapsed_s); });
      }
      if (tail) {
        tail.textContent = status.log_tail || "";
        tail.scrollTop = tail.scrollHeight;        // stay pinned to the newest line
      }
      // "starting" is a run whose engine has not written run.json yet: nothing has finished, so
      // keep asking — but a starting page has no stage rows, so as soon as the engine has written
      // something it asks for, the server's page is the one worth showing. Any final state, too.
      const outOfDate = pageState === "starting" && status.state !== "starting";
      // ... unless the Stop (runstop.js) holds the page: its POST is out, or its fail-closed line must stay (P2 final I-1)
      const held = run.dataset.stopHold === "1";
      if ((outOfDate || !LIVE.includes(status.state)) && !held) { location.reload(); return; }
    } catch (err) {
      console.warn("run status poll failed:", err);   // a lost poll changes nothing: keep asking
    }
    setTimeout(poll, 2000);
  };
  poll();
}

// The analyst works in the background for minutes: poll its status and reload once it is no longer
// running, so the notes link (or the failure) appears without the reader reloading by hand.
const analyst = document.querySelector("[data-analyst-status-url]");
if (analyst) {
  const url = analyst.dataset.analystStatusUrl;
  const tick = async () => {
    try {
      const resp = await fetch(url);
      if (resp.ok && (await resp.json()).status !== "running") { location.reload(); return; }
    } catch (e) { /* the console restarted or the network blinked: keep trying */ }
    setTimeout(tick, 3000);
  };
  setTimeout(tick, 3000);
}
