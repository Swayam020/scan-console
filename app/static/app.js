// One script for every page, and it only enhances: with JS off the pages still work, the filter
// forms keep their submit button and tables simply are not sortable. The run page's live poller
// joins in Task 5, when there is a run to poll.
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
