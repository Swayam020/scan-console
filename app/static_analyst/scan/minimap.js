// scan/minimap.js: B9 item 4 (Swayam 29 Nov 22:3x, shot 17: "show a glimpse of the network map"). The Scan page's running screen
// draws the network map of this console's own running scan, small, in its right card (.sc-mapcard), under the card's caption and
// its "Open the live map" link. The Scan page is a UI-EFFORT-1 screen, so the mini view is display only (pen 29 Nov): it is inert
// (no focus, no pointer, no keyboard) and hidden from assistive tech (the caption says what it is); it has no control of its own;
// it lives inside the card, its own grid cell with overflow hidden, so it never sits over or moves another panel. The scope list,
// the authorise controls and Stop are on other screens or in the top bar: the card is on the running screen only.
// Data: one GET of the run's own feed (the route Home and History read) on each of the page's reads (every 10 s while running);
// the shared scene (dash/atlas/scene.js) draws it on the plane in the nested layout Swayam approved for Live, the map and the twin
// (one network ring, the groups inside; build 10 item 2, scene opt.nested from ui-1), and without the camera (so no camera hands and no listeners). A failed read keeps the last picture; the module is loaded on its own (page.js), so a broken one never takes the page down.
import { getJSON } from '/static/ui/net.js';
import { createFeed } from '/static/ui/feed.js';
import { createScene } from '/static/ui/dash/atlas/scene.js';

// pen 29 Nov: never faster than the page's own running poll (10 s, page.js refresh): a redraw sooner (a click, a 2 s follow) reads
// nothing new; a read in flight is never doubled; no timer of its own, so leaving the page (destroy) ends it
const EVERY_MS = 10000;
const CSS_ID = 'atlas-css';                                  // the id map.js and Live give the same sheet: loaded once

export function mountMini(ctx) {
  let link = null;
  if (!document.getElementById(CSS_ID)) {
    link = document.createElement('link'); link.id = CSS_ID; link.rel = 'stylesheet'; link.href = '/static/ui/dash/atlas/style.css';
    document.head.appendChild(link);
  }
  const el = document.createElement('div');
  el.className = 'at sc-mini'; el.inert = true; el.setAttribute('aria-hidden', 'true');
  el.innerHTML = '<canvas class="at-scene"></canvas><div class="at-labs"></div><div class="at-live"></div>';
  let feed = null, sc = null, key = '', tried = '', busy = false, gone = false, lastAt = -Infinity;   // tried: the run last read, ok or not
  const words = () => {
    const c = el.getBoundingClientRect(), card = el.parentNode;
    return card ? [...card.querySelectorAll('.sc-mapcap, .sc-mapbtn')].map((e) => e.getBoundingClientRect()).filter((a) => a.width)
      .map((a) => ({ l: a.left - c.left, r: a.right - c.left, t: a.top - c.top, b: a.bottom - c.top })) : [];
  };
  async function read(st) {
    const k = `${st.site}\n${st.run_id}`;
    // review 7c879725 MUST-1: the throttle is on the run last TRIED, so a failed read (or a failed scene) waits 10 s too
    if (busy || gone || (k === tried && performance.now() - lastAt < EVERY_MS)) return;
    busy = true; lastAt = performance.now(); tried = k;
    try {
      const snap = await getJSON(`/api/runs/${encodeURIComponent(st.site)}/${encodeURIComponent(st.run_id)}/feed`);
      if (gone) return;
      if (!sc || k !== key) {
        sc?.destroy(); sc = null;
        const next = createFeed({ snapshot: snap });
        // review 6ced8366 SHOULD-2: the lights keep clear of the card's caption and link (the map's opt.clear shape, host px)
        sc = createScene(el, next, { model: ctx.model }, { districts: () => ctx.model.districtsOf(next.meta, next.state), tall: true, plane: true, nested: true, clear: words });
        feed = next; key = k;            // review NIT-2: only once the scene is made, so a failed one is tried again on the next read
        feed.start();
      } else feed.load(snap);
    } catch { /* the last picture stands */ }
    busy = false;
  }
  return {
    // the running screen was drawn again: the same mini view goes into its new card (no new scene), and the run is read again;
    // never awaited (pen 29 Nov): a slow or failed read never delays the page's own state reads or its draw
    show(card, st) { if (gone) return; if (el.parentNode !== card) card.prepend(el); read(st); },
    destroy() { gone = true; sc?.destroy(); sc = null; el.remove(); link?.remove(); },
  };
}
