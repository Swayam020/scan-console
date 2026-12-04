// pages/map.js: the Network map (T10; design 3, Atlas, frame 3-network-map.png). The night landscape (../dash/atlas/scene.js) with
// the devices in districts: each detected network split by device class (model.districtsOf). On it: find and filter (search, three
// filters), the devices by worst problem (what the marks mean, a 2D view, a plain description of the view), the device picked (or,
// until one is picked, the device with the worst problem) and the 2D twin.
// Data: only `feed` and `ctx.model`. Nothing is invented: the feed carries no route or hop from the internet to an inside device,
// so none is drawn and the device card says so; a gold line joins "The internet" only to a device found on an approved public
// address; "New since last scan" needs this run's comparison and says when there is none. Repaints: the scene's (at most 4 a second).
import { createScene } from '../dash/atlas/scene.js';
import { mountKey } from '../dash/atlas/key.js';
import { whyNot } from './unconfirmed.js';
import { words } from './unconfirmed.js';   // NEXT 251 follow-up: a held Stop's why on the tag and the scene's not-checked words
import { mountInetCard, inetWord } from './inetcard.js';
import { POV_HTML, wirePov } from '../dash/atlas/pov.js';

const LIST = [                                               // the legend: the worst-problem rows, then the device states; a row shows when it has devices
  { k: 'critical', label: 'Critical' }, { k: 'high', label: 'High' }, { k: 'medium', label: 'Medium' }, { k: 'low', label: 'Low' },
  { k: 'unknown', label: 'A match with no score' }, { k: 'possible', label: 'Possible matches: check first' }, { k: 'none', label: 'Nothing found' }, { k: 'fragile', label: 'Left alone' },
  { k: 'checking', label: 'Still being checked' }, { k: 'not-checked', label: 'Not checked' },
];
const TAGS = 3, TAG_MAX = 5;                                 // name tags on the scene: the worst devices (model.labelRank), every known-exploited one on top (at most TAG_MAX), and the one picked

export function mount(host, feed, ctx) {
  const M = ctx.model, { esc, fmt, sevMark, kevTag, svgIcon } = ctx.ui;
  const links = ['../dash/atlas/style.css', './map.css'].map((href, i) => {
    const id = i ? 'map-css' : 'atlas-css', had = document.getElementById(id);
    if (had) return null;
    const l = document.createElement('link'); l.id = id; l.rel = 'stylesheet'; l.href = new URL(href, import.meta.url).href; document.head.appendChild(l); return l;
  });

  host.innerHTML = `<div class="page-map"><div class="at mp">
    <section class="at-hud mp-find" aria-label="Find and filter">
      <label class="mp-search">${svgIcon('search')}<input type="search" placeholder="Search a device, address or service" aria-label="Search a device, address or service" autocomplete="off"></label>
      <span class="mp-count" role="status" aria-live="polite"></span>
      <div class="mp-chips" role="group" aria-label="Show only"></div>
    </section>
    <canvas class="at-scene" tabindex="0" role="application" aria-roledescription="network map"
      aria-label="Your network as a map of light: each light is a device in its group, coloured by its worst problem; a taller light is a worse problem. Arrow keys move between devices, Enter shows the device below. Press T for the 2D view."></canvas>
    <div class="at-grain" aria-hidden="true"></div>
    <div class="at-labs" aria-hidden="true"></div>
    <div class="mp-flat" hidden></div>
    <div class="at-empty" hidden></div>
    <section class="at-hud mp-layer" aria-labelledby="mp-layer-h" hidden><h2 class="mp-layer-cap" id="mp-layer-h">The internet layer · seen from the inside scan</h2><div class="in-panel mp-layer-b"></div>
      <p class="mp-layer-foot">No outside scan has run yet: this layer shows only what the inside scan saw.${ctx.lan ? '' : ' <a class="linkish" href="#/settings">The outside scan: Settings</a>'}</p></section>
    <section class="at-hud mp-dev" aria-label="The device shown"></section>
    <section class="at-hud mp-legend" aria-labelledby="mp-legend-h"><h2 id="mp-legend-h">Devices by worst problem</h2><ul></ul><p class="mp-note"></p>
      <div class="mp-btns"><button class="btn small" data-act="flat" aria-pressed="false">2D view (T)</button><button class="btn small" data-act="describe" aria-expanded="false" aria-controls="mp-desc">Describe this view</button></div>
      <p class="mp-desc" id="mp-desc" hidden></p></section>
    ${POV_HTML}
    <section class="at-hud at-twin" aria-label="2D twin"><div class="at-twin-h"><h2>2D twin</h2><span>same devices, top-down</span></div><div class="at-twin-b"></div></section>
    <div class="at-live" role="status" aria-live="polite" aria-atomic="true"></div>
  </div></div>`;
  const root = host.querySelector('.mp'), $ = (q) => root.querySelector(q);
  const el = { q: $('.mp-search input'), count: $('.mp-count'), chips: $('.mp-chips'), dev: $('.mp-dev'), list: $('.mp-legend ul'), note: $('.mp-note'),
    layer: $('.mp-layer'), flatBtn: $('[data-act="flat"]'), descBtn: $('[data-act="describe"]'), desc: $('.mp-desc'), flat: $('.mp-flat'), empty: $('.at-empty') };
  const set = (node, html) => { if (node.dataset.h !== html) { node.innerHTML = html; node.dataset.h = html; } };
  const povBar = wirePov(root);                              // build 9 item 3 (Swayam 29 Nov 22:3x): the map turns and zooms like Live, the same toolbar

  // ---------- what is shown: the search, one filter at a time, the device picked ----------
  // ONE-MAP (Swayam 29 Nov 17:23): the old Internet-facing route opens this map with the Internet layer on; the chip is the layer's switch
  let sc = null;                                             // the scene (made below; the filters read it once it is there)
  // frame C: on a short desktop screen the card lists 2 problems (two lines each, the pen's ruling), so the ground keeps its height (review 173a0b07 S2: declared before the scene, no TDZ)
  const SHORT = matchMedia('(max-height: 860px) and (min-width: 1101px)'), few = () => (SHORT.matches ? 2 : 3);
  const onShort = () => { drawDevice(); foot2(); };
  SHORT.addEventListener('change', onShort);
  let q = '', chip = /^#\/internet\b/.test(location.hash) ? 'inet' : null, picked = null, flat = false;
  if (chip) history.replaceState(history.state, '', `${location.pathname}${location.search}#/map`);   // review NIT-3: the old link arms the layer once (a remount starts with it off)
  // NEXT 319-B: the raw role id too (a site role's id finds it; 'unknown' is a key, not a word to search)
  // review 9f8e272a SHOULD-1: the search is `hay`; a local `words` hid unconfirmed's (the held-Stop why on the Map, since 76627d30)
  const hay = (v) => [M.nameOf(v), v.ip, M.roleLabel(v), v.role !== 'unknown' && v.role, v.os, v.vendor, ...(v.ports || []).flatMap((p) => [p.service, p.product, String(p.port)])].filter(Boolean).join(' ').toLowerCase();
  const diff = () => feed.state.diff;
  const compared = () => Boolean(diff() && diff().previous != null);
  const isNew = (id) => compared() && (diff().new || []).includes(id);
  const CHIPS = [
    { id: 'inet', label: 'Public addresses', test: (r) => r.inet, glyph: 'inet', layer: true },   // B9: never an internet-labelled 0 (review 1585ce64 MUST-1)
    { id: 'fragile', label: 'Fragile, left alone', test: (r) => r.status === 'fragile', glyph: 'frag' },
    { id: 'new', label: 'New since last scan', test: (r) => isNew(r.id), glyph: 'new' },
  ];
  // the Internet layer with no device on public addresses dims nothing (the layer card says why)
  const filter = () => (chip === 'inet' && ![...(sc?.recs().values() || [])].some((r) => r.inet) ? null : chip);
  const matches = (r) => (!q || hay(r.v).includes(q)) && (!filter() || CHIPS.find((c) => c.id === filter()).test(r));
  const dimmed = (r) => Boolean(q || filter()) && !matches(r);

  // the Atlas target (Swayam approved 26-27 Nov and 29 Nov 17:38): one wide plane under the find and key cards, over the device card and the twin
  const inetCard = mountInetCard(el.layer.querySelector('.mp-layer-b'), feed, ctx);
  sc = createScene(root, feed, { ...ctx, tip: document.getElementById('tip') }, {
    districts: () => M.districtsOf(feed.meta, feed.state), tall: true, plane: true, inetWord: (n) => inetWord(feed, ctx, n), keep: cards, clear: foot, pick: (id) => pick(id), enterWord: 'Press Enter to show it below.',
    dim: dimmed, tags: () => tagIds(), twin: $('.at-twin-b'), after: () => words2(), heldWhy: () => words(ctx)?.why,
    camera: true, viewChanged: povBar.viewChanged, wheelHint: povBar.wheelHint,   // build 9 item 3: Live's camera, and with it Live's framing of the devices
    // frame C (ui-1 + ui-3, 29 Nov): the horizon sits no higher than just under the find card, so the nested ring gets the ground
    horizon: () => { const c = $('.at-scene').getBoundingClientRect(), f = $('.mp-find').getBoundingClientRect(); return f.bottom - c.top + 16; },
  });
  povBar.bind(sc);
  function pick(id) { picked = id; sc.select(id); drawDevice(); foot2(); if (flat) set(el.flat, sc.twinSVG(true)); }
  // map.css: the toolbar and the wheel note sit just above the device card and the twin; a pick can change the card's height
  // with no repaint (review 29833161 SHOULD), so it is set after each pick as well as after each repaint
  function foot2() { root.style.setProperty('--mp-foot', `${Math.max(el.dev.offsetHeight, $('.at-twin').offsetHeight)}px`); }   // NEXT 177: the big 2D view's ring moves at once
  function cards() {                                         // the find and key cards on the scene (host px): rows keep to the side of them
    const c = $('.at-scene').getBoundingClientRect();
    const open = $('.mp-key[open] .mk-panel'), lift = open ? open.offsetHeight + 8 : 0;   // item 5: an open key lies over the scene, the rows never move for it
    return [[$('.mp-find'), 0], [$('.mp-legend'), lift], [$('.mp-layer'), 0]].filter(([e]) => !e.hidden).map(([e, up]) => [e.getBoundingClientRect(), up]).filter(([a]) => a.width && a.top < c.bottom)
      .map(([a, up]) => ({ l: a.left - c.left, r: a.right - c.left, b: a.bottom - c.top + 8 - up }));   // re-read 029e3311 nit B: the lift stays the legend's
  }
  function foot() {                                          // the Atlas plane (scene.js opt.plane) keeps over the device card and the 2D twin
    const c = $('.at-scene').getBoundingClientRect();
    return [$('.mp-dev'), $('.at-twin'), povBar.pov].filter((e) => !e.hidden).map((e) => e.getBoundingClientRect()).filter((a) => a.width && a.top < c.bottom)
      .map((a) => ({ l: a.left - c.left, r: a.right - c.left, t: a.top - c.top, b: a.bottom - c.top }));
  }
  const ranked = () => [...sc.recs().values()].filter((r) => r.lit && r.level !== 'none').sort((a, b) => M.labelRank(b.v, feed.state) - M.labelRank(a.v, feed.state));
  // b10 mid-scan walk item 5 (pen 30 Nov): a known-exploited device gets its tag (labelRank lifts only a critical one), ON TOP of the
  // top TAGS in label order, never instead of one (a critical device never loses its tag to a medium one); at most TAG_MAX: above
  // it the known exploited go first, worst level first (label order within a level), then the top TAGS
  function tagIds() {
    const all = ranked(), top = all.slice(0, TAGS), kev = all.filter((r) => r.kev);
    let pick = [...top, ...kev.filter((r) => !top.includes(r))];
    if (pick.length > TAG_MAX) pick = [...[...kev].sort((a, b) => M.LEVEL_RANK[b.level] - M.LEVEL_RANK[a.level]), ...top.filter((r) => !r.kev)].slice(0, TAG_MAX);
    // pen 30 Nov (review 1c6d5e15 NIT 1): the card's device counts inside TAG_MAX: not tagged yet and no room, it takes the lowest
    // non-KEV place (the last in pick, which keeps label order); every place known exploited: the last one (the card's device is
    // ringed and named in the card, so it is always tagged); never more than TAG_MAX tags
    const ids = pick.map((r) => r.id), cur = shownId();
    if (cur && !ids.includes(cur)) {
      if (ids.length < TAG_MAX) ids.push(cur);
      else { const i = pick.map((r) => !r.kev).lastIndexOf(true); ids[i < 0 ? ids.length - 1 : i] = cur; }
    }
    return ids;
  }
  // the card's default: the worst level first (confirmed before not confirmed, known exploited first), then the shared label order
  const worse = (a, b) => (M.LEVEL_RANK[b.level] - M.LEVEL_RANK[a.level]) || (b.sure - a.sure) || (b.kev - a.kev) || (M.labelRank(b.v, feed.state) - M.labelRank(a.v, feed.state));
  function shownId() { const recs = sc.recs(); if (picked && recs.has(picked)) return picked; return ranked().sort(worse)[0]?.id || null; }

  // ---------- the page's words, after each repaint ----------
  function words2() {
    const s = feed.state, all = [...sc.recs().values()], isLive = s.phase.live, ended = !isLive && s.run.state !== 'idle', noDevs = ended && M.totals(s).devices == null;
    el.empty.hidden = all.length > 0;
    povBar.pov.hidden = !all.length || flat;                 // the view controls once there is something to look at, and not over the 2D view
    foot2();
    const halting = Boolean(ctx.stopFailed?.() || ctx.stopping?.());   // SAFETY T07b (T07 NIT-5): no "looking" while the Stop says stopping or not confirmed
    const checking = typeof ctx.slotRead === 'function' && !ctx.slotRead();   // review 11c80e31 SHOULD-1 (NEXT 164): no end word before the first slot read
    if (!all.length) set(el.empty, `<p>${isLive && !halting ? 'Looking for devices. Each one shows here as it answers.' : isLive ? 'None found yet in this scan.' : noDevs ? (halting || checking ? 'Not checked yet' : 'Not checked in this scan') : halting || checking ? 'None found yet in this scan.' : 'None found'}</p>`);   // a stop out is no end (MUST-2)
    const cur = shownId(); if (sc.selected() !== cur) sc.select(cur);   // the device in the card is ringed on the map and in the twin
    const held = halting ? 'Not counted yet: the Stop is still under way or not confirmed.' : checking ? 'Not counted yet: the console is still reading this scan\'s state.' : '';   // NIT-3 (873e80c2): a held chip says why
    drawChips(all, noDevs, held); drawLegend(all, noDevs, halting || checking); drawDevice();
    if (el.layer.hidden !== (chip !== 'inet')) { el.layer.hidden = chip !== 'inet'; sc.schedule(); }   // the plane keeps under the layer card
    if (chip === 'inet') inetCard.draw();
    if (flat) {                                              // K6: a redraw keeps the keyboard on the same device
      const had = document.activeElement?.closest?.('.mp-flat [data-id]')?.dataset.id;
      set(el.flat, sc.twinSVG(true));
      if (had && !el.flat.contains(document.activeElement)) [...el.flat.querySelectorAll('[data-id]')].find((n) => n.dataset.id === had)?.focus({ preventScroll: true });
    }
    if (!el.desc.hidden) set(el.desc, describe(all));
    const n = all.filter(matches).length;
    set(el.count, q || filter() ? `${fmt(n)} ${M.pl(n, 'device matches', 'devices match')}` : '');
  }
  function drawChips(all, noDevs, held) {                        // a run that never listed devices: every count is "—", never 0
    const live = feed.state.phase.live, d = diff();
    set(el.chips, CHIPS.map((c) => {
      let n = noDevs ? null : all.filter(c.test).length, off = false, why = noDevs ? (held ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : '';   // F3 (pen 30 Nov)
      if (!n && held) { n = null; why = why || held; }   // review 11c80e31 SHOULD-2: while a stop is out or the slot not read, "—", never a final 0
      if (c.id === 'inet' && !why) why = 'Devices the inside scan found on the public addresses you approved. Open to the internet: not checked yet (no outside scan).';
      if (!n && !c.layer) off = true;                   // the Internet layer's switch works with none: its card says what the scan saw
      if (c.id === 'new' && !compared()) { off = true; n = null; why = live && !d ? 'The comparison with the last scan appears when this scan finishes.' : d && d.previous == null ? 'This is the first scan of this network: nothing to compare with.' : 'No comparison with an earlier scan for this scan.'; }
      return `<button class="mp-chip" data-chip="${c.id}" aria-pressed="${chip === c.id}" ${off ? 'disabled' : ''}${why ? ` title="${esc(why)}"` : ''}><i class="g ${c.glyph}" aria-hidden="true"></i>${esc(c.label)} <span class="c">${n == null ? '—' : fmt(n)}</span>${why ? `<span class="mp-sr">: ${esc(why)}</span>` : ''}</button>`;
    }).join(''));
  }
  function bucket(r) { return r.status === 'fragile' ? 'fragile' : !r.lit ? r.status : r.level === 'none' && r.v?.possible?.length ? 'possible' : r.level; }   // b9 S5: possible-only is never "Nothing found"
  // review uip-nav 432344c0 item 3 MUST-2: the feed reads the run over while the Stop is still out (for good when it fails): while the Stop
  // says stopping or not confirmed (halting, the page's ctx test) the legend says "No devices yet.", never the final "No devices found."
  function drawLegend(all, noDevs, halting) {
    const by = {}; for (const r of all) by[bucket(r)] = (by[bucket(r)] || 0) + 1;
    const unsure = {}; for (const r of all) if (r.lit && M.LEVELS.includes(r.level) && !r.sure) unsure[r.level] = (unsure[r.level] || 0) + 1;   // said as such (T07 review MUST-2)
    // B9 item 6: why the fragile ones were left alone, from this run (model.fragileLine), under their row
    const fragWhy = by.fragile ? M.fragileLine(feed.meta.scope, all.filter((r) => r.status === 'fragile').map((r) => r.v)) : null;
    // NEXT 251 (pen 30 Nov): the not-checked row's reason follows a hold as the device card does (whyNot: a Stop's words first), then
    // the lookup's own reason when it ran (noVersionWhy); nothing when neither
    const ncWhy = by['not-checked'] ? whyNot(ctx, M.legendNoVersion(M), feed.state) : '';
    set(el.list, LIST.filter((x) => by[x.k]).map((x) => `<li><span class="mp-lab"><span class="mp-k ${x.k}">${esc(x.label)}</span>${x.k === 'none' ? `<span class="mp-unsure mp-q">(we cannot see inside ${by.none === 1 ? 'the device' : 'these devices'})</span>` : x.k === 'not-checked' && ncWhy ? `<span class="mp-unsure mp-q">(${esc(ncWhy)})</span>` : ''}</span><b class="mono">${fmt(by[x.k])}${unsure[x.k] ? `<span class="mp-unsure"> · ${fmt(unsure[x.k])} not confirmed</span>` : ''}</b>${x.k === 'fragile' && fragWhy ? `<small class="mp-why">${esc(fragWhy)}</small>` : ''}</li>`).join('')
      || `<li class="none">${noDevs ? (halting ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : feed.state.phase.live || halting ? 'No devices yet.' : 'No devices found.'}</li>`);
    const note = ['Taller light = worse problem.'];
    if (all.some((r) => r.inet)) note.push('Gold line = a device on a public address you approved.');
    if (all.some((r) => r.lit && !r.sure)) note.push('A hollow centre: not confirmed.');
    if (all.some((r) => r.recent && r.status !== 'fragile')) note.push('Aqua rings: news in the last minute.');
    set(el.note, esc(note.join(' ')));
  }

  // ---------- the device card: the one picked, else the worst problem on the map ----------
  function problems(v) {
    const rows = [...v.findings.filter((f) => f.severity !== 'info').map((f) => ({ level: M.levelClass(f.severity), word: M.LEVEL_LABEL[M.levelClass(f.severity)] || 'No score', text: M.clientText(f.title), sure: true })),
      // note 2 item 2 here too (hunt 29 Nov): the short plain title, never the raw NVD text cut mid-sentence (it stays in the CVE panel)
      ...v.vulns.map((r) => ({ level: M.levelOf(r.cvss), word: M.rowWord(r.cvss), text: `${r.cve}: ${M.cvePlainTitle(r.cve, [M.productName(v.ports.find((p) => p.port === r.port))], r.cvss)}`, kev: r.kev, sure: M.honesty(r).confirmed }))];
    return rows.sort((a, b) => (M.LEVEL_RANK[b.level] ?? -2) - (M.LEVEL_RANK[a.level] ?? -2));
  }
  function drawDevice() {
    const id = shownId(), r = id && sc.recs().get(id);
    if (!r) { set(el.dev, `<p class="mp-none">${sc.recs().size ? 'Pick a light to see that device here: its address, its problems and how it was found.' : 'The device you pick on the map shows here.'}</p>`); return; }
    const s = feed.state, v = r.v;
    const where = r.d.n.cidr || r.d.n.label;
    const sys = [v.os, v.vendor].filter(Boolean).join(' · ');
    const ports = M.portsChecked(s) ? `${fmt(v.open_ports)} open ${M.pl(v.open_ports, 'port', 'ports')}` : 'open ports not checked';
    const tags = [r.status === 'fragile' ? '<span class="mp-k fragile">Left alone on purpose</span>' : !r.lit ? `<span class="mp-k ${r.status}">${r.status === 'checking' ? 'Still being checked' : esc(M.notCheckedWord(v, s, words(ctx)?.why))}</span>`
      : r.level === 'none' ? (v.possible.length ? '<span class="mp-k possible">Possible matches: check first</span>' : '<span class="mp-k none">Nothing found</span> <span class="conf">(we cannot see inside the device)</span>') : `${sevMark(r.level)}${r.wordSure ? '' : ' <span class="conf">not confirmed</span>'}`];
    if (r.kev) tags.push(kevTag(r.kevWord));
    if (r.inet) tags.push('<span class="mp-inet">Public address</span>');
    const reach = r.inet
      ? `<p>Found on a public address you approved${M.portsChecked(s) && v.ports?.length ? `, with ${v.ports.slice(0, 4).map((p) => `port <span class="mono">${M.portText(p.port)}</span>`).join(', ')} open` : ''}.</p>`
      : '<p>Not known from this scan: it lists devices on the public addresses you approved, never which inside device answers behind them.</p>';
    let probs;
    if (r.status === 'fragile') probs = '<p class="steel">Found, but not probed on purpose: this kind of device can fail when it is scanned. It is listed so that nothing is hidden.</p>';
    else if (r.status === 'checking') probs = '<p class="steel">Still being checked. Its known vulnerabilities appear as soon as they are matched.</p>';
    else if (r.status === 'not-checked') probs = `<p class="steel">Not checked: ${esc(whyNot(ctx, M.forDevice(M, v), s))}.</p>`;   // pen 30 Nov 3b: the device's reason, after a Stop's words
      // NEXT 162: a Stop out or the slot unread: never "ended"
    else {
      const rows = problems(v), c = {}; for (const x of rows) c[x.level] = (c[x.level] || 0) + 1;
      const split = ['critical', 'high', 'medium', 'low', 'unknown'].filter((l) => c[l]).map((l) => `${fmt(c[l])} ${l === 'unknown' ? 'with no score' : l}`).join(', ');
      probs = rows.length
        ? `<h3>Its problems: ${fmt(rows.length)}${split ? ` (${split})` : ''}</h3><ul class="mp-probs">${rows.slice(0, few()).map((x) => `<li title="${esc(x.text)}">${sevMark(x.level, '')}<span><span class="mp-sr">${esc(x.word)}: </span>${esc(x.text)}${x.sure ? '' : ' <span class="conf">not confirmed</span>'}</span></li>`).join('')}</ul>${rows.length > few() ? `<p class="muted">and ${fmt(rows.length - few())} more on its device page</p>` : ''}`
        : `<p class="steel">${v.possible.length ? 'No confirmed or likely vulnerability' : 'Nothing found (we cannot see inside the device)'}.</p>`;
    }
    set(el.dev, `<div class="mp-who"><span class="mp-cap">${picked === id ? 'Selected device' : 'The worst problem on the map'}</span>
        <h2 title="${esc(r.name)}">${esc(r.name)}</h2><div class="mono steel">${esc(v.ip)} · ${esc(where)} · ${esc(M.roleLabel(v))}${v.unknown_why ? ` · ${esc(v.unknown_why)}` : ''}</div>
        <p>${sys ? `${esc(sys)} · ` : ''}${ports}</p><div class="mp-tags">${tags.join('')}</div></div>
      <div class="mp-reach"><span class="mp-cap">Public address</span>${reach}</div>
      <div class="mp-probs-col">${probs}<div class="mp-btns"><button class="btn small primary" data-open="${esc(id)}">Device page</button></div></div>`);
  }

  // ---------- describe this view: the map in plain words ----------
  function describe(all) {
    if (!all.length) return 'The map has no devices yet.';
    const groups = sc.dists().map((d) => {
      const crit = d.n.devices.filter((v) => M.deviceMark(v).level === 'critical').length;
      return `${d.n.name || 'Network'}${d.n.cidr ? ` on ${d.n.cidr}` : ''}: ${fmt(d.c)} ${M.pl(d.c, 'device', 'devices')}${crit ? `, ${fmt(crit)} critical` : ''}.`;
    });
    const frag = all.filter((r) => r.status === 'fragile').length, inet = all.filter((r) => r.inet).length, worst = shownId() && sc.recs().get(shownId());
    const parts = [`The map shows ${fmt(all.length)} ${M.pl(all.length, 'device', 'devices')} in ${fmt(groups.length)} ${M.pl(groups.length, 'group', 'groups')}.`, ...groups];
    if (worst) parts.push(`The worst problem is on ${worst.name}: ${sc.levelText(worst).toLowerCase()}.`);
    if (inet) parts.push(`${fmt(inet)} ${M.pl(inet, 'device is', 'devices are')} on public addresses you approved.`);
    if (frag) parts.push(`${fmt(frag)} fragile ${M.pl(frag, 'device was', 'devices were')} left alone on purpose.`);
    if (q || chip) parts.push(`Shown brightly: the ${fmt(all.filter(matches).length)} that match the search or filter.`);
    return esc(parts.join(' '));
  }

  // ---------- controls ----------
  const onInput = () => { q = el.q.value.trim().toLowerCase(); sc.repaintMarks(); words2(); };
  const onSearchKey = (e) => { if (e.key === 'Enter') { const r = [...sc.recs().values()].find(matches); if (r) pick(r.id); } };
  const toggleFlat = () => { flat = !flat; root.classList.toggle('flat', flat); el.flat.hidden = !flat; el.flatBtn.setAttribute('aria-pressed', String(flat)); povBar.pov.hidden = flat || !sc.recs().size; if (flat) set(el.flat, sc.twinSVG(true)); };
  const onClick = (e) => {
    const c = e.target.closest('[data-chip]'); if (c && !c.disabled) { chip = chip === c.dataset.chip ? null : c.dataset.chip; sc.repaintMarks(); words2(); return; }
    const o = e.target.closest('[data-open]'); if (o) { ctx.openDevice(o.dataset.open); return; }
    if (e.target.closest('[data-act="flat"]')) { toggleFlat(); return; }
    if (e.target.closest('[data-act="describe"]')) { el.desc.hidden = !el.desc.hidden; el.descBtn.setAttribute('aria-expanded', String(!el.desc.hidden)); if (!el.desc.hidden) set(el.desc, describe([...sc.recs().values()])); return; }
    const g = e.target.closest('.mp-flat [data-id]'); if (g) pick(g.dataset.id);
  };
  const onKey = (e) => {                                     // T: the 2D view, unless the user is typing
    const g = (e.key === 'Enter' || e.key === ' ') && e.target.closest?.('.mp-flat [data-id]');   // NEXT 169 K6: a flat-view device
    if (g) { e.preventDefault(); pick(g.dataset.id); return; }
    if ((e.key === 't' || e.key === 'T') && !e.altKey && !e.ctrlKey && !e.metaKey && !e.target.closest('input, textarea, select, [contenteditable]')) { e.preventDefault(); toggleFlat(); }
  };
  el.q.addEventListener('input', onInput); el.q.addEventListener('keydown', onSearchKey); root.addEventListener('click', onClick); document.addEventListener('keydown', onKey);
  const offDiff = feed.on('diff', () => sc.schedule());
  // UI tonight item 5: the shared "What each mark means" key, at the foot of the legend card. Open, the card rises over the 2D twin
  // and scrolls if it must (map.css); the scene does not lay out again, so no light moves while the key is read
  const key = mountKey($('.mp-legend'), { height: 'plane', news: true, inet: true, guess: true, cls: 'mp-key' });
  sc.render();

  return {
    destroy() {
      SHORT.removeEventListener('change', onShort); key.destroy(); inetCard.destroy(); sc.destroy(); povBar.destroy(); offDiff(); document.removeEventListener('keydown', onKey); root.removeEventListener('click', onClick);
      links.forEach((l) => l?.remove()); host.innerHTML = '';
    },
    highlight(id) { pick(id); },
    stopChanged() { words2(); sc.redrawTwin(); sc.schedule(); inetCard.again(); },                             // frame.js: the Stop's line changed (T07b)
  };
}
