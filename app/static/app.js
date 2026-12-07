// One script for the old pages still kept (the unknowns page, the analyst page, the classic new-scan form /ui Advanced
// reads, the error page), and it only enhances: with JS off the pages still work. NEXT 458a removed the run page's live
// poller, the filter selects and the sortable tables with the pages that had them.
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

// The analyst page (until 458c): the analyst works in the background for minutes, so poll its status and reload
// once it is no longer running, so the notes (or the failure) appear without the reader reloading by hand.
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
