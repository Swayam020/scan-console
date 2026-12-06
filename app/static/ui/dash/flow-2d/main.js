// dash/flow-2d/main.js: "Signal flow" as an SVG flow diagram (DESIGN §6, contract §11).
// Banks (one per asset class) -> one scanning gate (fill = state.progress) + a holding lane -> severity shelves.
// Data: only `feed` and `ctx.model`. Everything drawn is a device, a count from the feed, or the run's progress.
const NS = 'http://www.w3.org/2000/svg';
const PHONE = { endpoint: 'Endpoints', server: 'Servers', windows: 'Windows', network: 'Network', iot: 'Printer, camera', internet: 'Internet-facing', unknown: 'Not identified' };
const SHORT = { endpoint: 'Endpoints', server: 'Servers', windows: 'Windows', network: 'Network', iot: 'Printers, cameras', internet: 'Internet-facing', unknown: 'Not identified' };
const TRAYS = ['critical', 'high', 'medium', 'low', 'unknown', 'none', 'unchecked', 'fragile'];   // unknown = matches with no score

export function mount(el, feed, ctx) {
  const M = ctx.model, C = M.COLORS, tip = ctx.tip;
  const uid = 'f2' + Math.random().toString(36).slice(2, 7);
  if (!document.getElementById('flow2d-css')) {
    const l = document.createElement('link'); l.id = 'flow2d-css'; l.rel = 'stylesheet'; l.href = new URL('./style.css', import.meta.url).href; document.head.appendChild(l);
  }
  const reduced = () => M.reducedMotion();
  const offs = [];
  const timers = new Set();
  const later = (fn, ms) => { const t = setTimeout(() => { timers.delete(t); fn(); }, ms); timers.add(t); return t; };

  // ---------- DOM ----------
  el.innerHTML = '';
  const root = document.createElement('div'); root.className = 'f2';
  root.innerHTML = `<svg class="f2-svg" role="application" tabindex="0" aria-roledescription="signal flow diagram" aria-label="Signal flow: devices by type pass the scan and land on shelves by their worst level. Arrow keys move between devices, Enter opens a device, Escape clears. The Devices page lists the same devices as text.">
      <defs>${['critical', 'high', 'medium', 'low', 'unknown'].map((l) => `<pattern id="${uid}-h-${l}" patternUnits="userSpaceOnUse" width="3.2" height="3.2" patternTransform="rotate(45)"><rect width="3.2" height="3.2" fill="${C[l]}" fill-opacity=".14"/><rect width="1.3" height="3.2" fill="${C[l]}"/></pattern>`).join('')}
        <pattern id="${uid}-h-fragile" patternUnits="userSpaceOnUse" width="4" height="4" patternTransform="rotate(-45)"><rect width="1.2" height="4" fill="${C.none}"/></pattern>
        <linearGradient id="${uid}-gfill" x1="0" y1="1" x2="0" y2="0"><stop offset="0" style="stop-color:var(--blue)"/><stop offset="1" style="stop-color:var(--signal)"/></linearGradient>
        <linearGradient id="${uid}-gfill-h" x1="0" y1="0" x2="1" y2="0"><stop offset="0" style="stop-color:var(--blue)"/><stop offset="1" style="stop-color:var(--signal)"/></linearGradient>
        <radialGradient id="${uid}-glow"><stop offset="0" style="stop-color:var(--signal)" stop-opacity=".16"/><stop offset="1" style="stop-color:var(--signal)" stop-opacity="0"/></radialGradient>
        <clipPath id="${uid}-gclip"><rect class="f2-gclip"/></clipPath>
      </defs>
      <g class="f2-bg"></g><g class="f2-bands"></g><g class="f2-gatel"></g><g class="f2-threads"></g><g class="f2-bankdots"></g><g class="f2-tokens"></g><g class="f2-labels"></g><g class="f2-fx"></g>
    </svg>
    <div class="f2-legend"><span class="f2-lg"></span><span class="f2-hint" role="note">Point at a device for a summary; select it for every CVE. Ctrl + scroll zooms.</span></div>
    <button type="button" class="f2-reset" hidden>Show the whole diagram</button>
    <div class="f2-live" role="status" aria-live="polite" aria-atomic="true"></div>`;
  el.appendChild(root);
  const svg = root.querySelector('svg');
  const G = Object.fromEntries(['bg', 'bands', 'gatel', 'threads', 'bankdots', 'tokens', 'labels', 'fx'].map((k) => [k, svg.querySelector(`.f2-${k}`)]));
  const legend = root.querySelector('.f2-lg');
  const hint = root.querySelector('.f2-hint');
  const resetBtn = root.querySelector('.f2-reset');
  const live = root.querySelector('.f2-live');
  const mk = (tag, attrs = {}, parent) => { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; };
  const esc = M.esc;

  // ---------- glyphs: one per asset class (model.CLASS_SHAPE), centred on 0,0 ----------
  function glyphD(cls, s) {
    const shape = M.CLASS_SHAPE[cls] || 'cube-outline', h = s / 2;
    const r = (w, hh, rr) => `M${-w / 2 + rr},${-hh / 2}h${w - 2 * rr}a${rr},${rr} 0 0 1 ${rr},${rr}v${hh - 2 * rr}a${rr},${rr} 0 0 1 ${-rr},${rr}h${-(w - 2 * rr)}a${rr},${rr} 0 0 1 ${-rr},${-rr}v${-(hh - 2 * rr)}a${rr},${rr} 0 0 1 ${rr},${-rr}z`;
    switch (shape) {
      case 'slab': return { d: r(s * 1.45, s * 0.82, s * 0.16), w: s * 1.45 };
      case 'block': return { d: r(s * 0.74, s * 1.16, s * 0.1), w: s * 0.74, inner: `M${-s * 0.24},${-s * 0.12}h${s * 0.48}M${-s * 0.24},${s * 0.16}h${s * 0.48}` };
      case 'hex': return { d: `M${-s * 0.66},0L${-s * 0.33},${-h}H${s * 0.33}L${s * 0.66},0L${s * 0.33},${h}H${-s * 0.33}Z`, w: s * 1.32 };
      case 'cylinder': { const w = s * 0.95, e = s * 0.26, hh = s * 1.1; return { d: `M${-w / 2},${-hh / 2 + e}A${w / 2},${e} 0 0 1 ${w / 2},${-hh / 2 + e}V${hh / 2 - e}A${w / 2},${e} 0 0 1 ${-w / 2},${hh / 2 - e}Z`, w, inner: `M${-w / 2},${-hh / 2 + e}A${w / 2},${e} 0 0 0 ${w / 2},${-hh / 2 + e}` }; }
      case 'diamond': return { d: `M0,${-s * 0.66}L${s * 0.6},0L0,${s * 0.66}L${-s * 0.6},0Z`, w: s * 1.2 };
      default: { const a = s * 0.55, c = s * 0.3;    // oblique cube: front square + top and side faces
        return { d: `M${-a},${-a + c}L${-a + c},${-a}H${a}V${a - c}L${a - c},${a}H${-a}Z`, w: 2 * a, inner: `M${-a},${-a + c}H${a - c}V${a}M${a - c},${-a + c}L${a},${-a}` }; }
    }
  }
  // how a device is painted: checking = outline, sure = solid, not sure = hatched + outline, nothing found = steel, fragile = steel hatch
  function paint(r) {
    if (r.status === 'checking' || (!r.placed && r.status !== 'fragile')) return { fill: 'none', stroke: C.checking, sw: 1.3, ink: C.checking };
    if (r.status === 'fragile') return { fill: `url(#${uid}-h-fragile)`, stroke: C.none, sw: 1.1, dash: '2 1.5', ink: C.none };
    if (r.status === 'not-checked' && r.level === 'none') return { fill: C.none, fillOp: 0.22, stroke: C.none, sw: 1.1, dash: '2 1.5', ink: C.none };
    if (r.level === 'none') return { fill: C.none, fillOp: 0.62, stroke: 'none', ink: C.none };
    const c = C[r.level];
    return r.sure ? { fill: c, stroke: 'none', ink: c } : { fill: `url(#${uid}-h-${r.level})`, stroke: c, sw: 1.2, ink: c };
  }
  const WR = { slab: 1.45, block: 0.74, hex: 1.32, cylinder: 0.95, diamond: 1.2, 'cube-outline': 1.1 };
  function glyphSVG(r, s, cls = r.cls, maxW = Infinity) {
    const wr = WR[M.CLASS_SHAPE[cls]] || 1.08; if (s * wr > maxW) s = maxW / wr;
    const g = glyphD(cls, s), p = paint(r);
    const innerCol = (p.fill === 'none' || p.stroke !== 'none') ? p.ink : 'var(--bg)';
    return `<path d="${g.d}" fill="${p.fill}" ${p.fillOp ? `fill-opacity="${p.fillOp}"` : ''} stroke="${p.stroke}" stroke-width="${p.sw || 0}" ${p.dash ? `stroke-dasharray="${p.dash}"` : ''} stroke-linejoin="round"/>${g.inner && s >= 9 ? `<path d="${g.inner}" fill="none" style="stroke:${innerCol}" stroke-opacity=".7" stroke-width="${s >= 13 ? 1.1 : 0.9}"/>` : ''}`;
  }

  // ---------- records ----------
  const recs = new Map();      // id -> { id, cls, status, level, sure, kev, cves, name, short, placed, found, tokEl, bankEl, thrEl, key, bkey }
  let selected = null, hovered = null, geo = null, W = 0, H = 0;
  const landQ = []; let landTimer = 0, landStart = 0;
  const cueQ = []; const cued = new Set(); let cueBusy = false;
  const isPinned = (r) => r.id === selected || r.level === 'critical';
  const shortName = (v) => { const n = M.nameOf(v); if (n === v.ip) return n; const first = n.split('.')[0]; return n.includes('.') && first.length >= 3 && !/^\d+$/.test(first) ? first : n; };
  // 'not-checked' (model.deviceStatus): matching never ran and the device has no rows: never "nothing found"
  const isUnchecked = (r) => r.status === 'not-checked' && r.level === 'none';

  function info(v) {
    const st = M.deviceStatus(v, feed.state), m = M.deviceMark(v);
    return { cls: M.CLASSES.some((c) => c.id === M.classOf(v)) ? M.classOf(v) : 'unknown', status: st, nover: M.noVersionRead(v, feed.state) ? M.noVersionWhy(feed.state) : '', level: m.level, sure: m.sure, kev: M.hasKev(v), cves: v.vulns.length, name: M.nameOf(v), short: shortName(v), ip: v.ip, found: v.found_t };
  }
  const rank = (r) => (r.status === 'fragile' ? -2 : M.LEVEL_RANK[r.level] ?? -1);

  function sync(animate) {
    const anim = animate && !reduced();
    for (const v of feed.devices()) {
      const n = info(v);
      let r = recs.get(v.id);
      if (!r) {
        r = { id: v.id, ...n, placed: n.status !== 'checking' && !anim, fresh: anim };
        recs.set(v.id, r);
        if (n.status !== 'checking' && anim) landQ.push(v.id);
        if (!anim && r.placed && r.level === 'critical') cued.add(r.id);
        continue;
      }
      const wasChecking = r.status === 'checking', oldLevel = r.level;
      if (n.cls !== r.cls || n.name !== r.name || n.cves !== r.cves) r.ping = anim && wasChecking;
      Object.assign(r, n);
      if (wasChecking && n.status !== 'checking') {
        if (anim) landQ.push(r.id); else { r.placed = true; if (r.level === 'critical') cued.add(r.id); }
      } else if (r.placed && oldLevel !== r.level) {
        if (anim) { r.redraw = true; maybeCue(r); } else if (r.level === 'critical') cued.add(r.id);
      }
    }
    if (landQ.length && !landTimer) { landStart = performance.now(); landTimer = setInterval(landStep, 60); }
    schedule();
  }
  function landStep() {
    if (!landQ.length) { clearInterval(landTimer); landTimer = 0; return; }
    const left = Math.max(1, Math.round((2000 - (performance.now() - landStart)) / 60));
    landQ.sort((a, b) => rank(recs.get(b)) - rank(recs.get(a)));
    const k = Math.max(1, Math.ceil(landQ.length / left));
    for (const id of landQ.splice(0, k)) { const r = recs.get(id); if (!r) continue; r.placed = true; r.redraw = true; maybeCue(r); }
    schedule();
  }
  let cueOver = 0;
  function maybeCue(r) {
    if (r.level !== 'critical' || !(r.sure || r.kev) || cued.has(r.id)) return;
    cued.add(r.id);
    if (cueQ.length >= 5) { cueOver++; return; }              // a burst: five cues, then one "+N more" line
    cueQ.push(r.id); runCue();
  }
  function overflowCue() {
    const tr = geo?.trays.find((t) => t.t === 'critical'); if (!tr || !cueOver || reduced()) { cueOver = 0; return; }
    const t = mk('text', { class: 'f2-cue-more', x: tr.x + tr.w - 12, y: tr.y + tr.h + 2, 'text-anchor': 'end' }, G.fx);
    t.textContent = `+${cueOver} more critical device${cueOver > 1 ? 's' : ''} landed`; cueOver = 0;
    later(() => t.remove(), 2600);
  }
  function runCue() {
    if (cueBusy || !cueQ.length || reduced()) { if (reduced()) cueQ.length = 0; else if (!cueBusy && !cueQ.length) overflowCue(); return; }
    cueBusy = true;
    later(() => {                                   // after the landing move
      const id = cueQ.shift(), p = geo?.tok.get(id);
      if (p && p.mode !== 'hidden') {
        const c = mk('circle', { cx: p.x, cy: p.y, r: Math.max(p.w, 16) / 2 + 4, class: 'f2-pulse', fill: 'none', stroke: C.critical, 'stroke-width': 2 }, G.fx);
        later(() => c.remove(), 1000);
      }
      later(() => { cueBusy = false; if (cueQ.length) runCue(); else overflowCue(); }, 800);
    }, 320);
  }

  // ---------- layout ----------
  // text is measured in the SVG itself (getComputedTextLength), cached per class + string; the cache clears when fonts load
  const meas = mk('text', { class: 'f2-meas', x: -9999, y: -9999, 'aria-hidden': 'true' }, svg);
  const tw = new Map();
  function measure(str, cls) {
    const k = cls + '|' + str; let w = tw.get(k);
    if (w == null) { meas.setAttribute('class', `f2-meas ${cls}`); meas.textContent = str; w = meas.getComputedTextLength(); tw.set(k, w); }
    return w;
  }
  document.fonts?.ready.then(() => { tw.clear(); schedule(); });
  const textW = (str) => measure(str, 'f2-chip-t');
  const cntW = (r) => (r.cves ? measure(String(r.cves), 'f2-chip-n') + 6 : 0);
  function chipWidth(r) { return Math.min(160, Math.max(58, 24 + textW(r.short) + 8 + cntW(r) + (r.kev ? 13 : 0) + 6)); }

  function layout() {
    const rect = svg.getBoundingClientRect();
    W = Math.max(280, Math.round(rect.width)); H = Math.max(260, Math.round(rect.height));
    if (view.W !== W || view.H !== H) { view = { x: 0, y: 0, w: W, h: H, W, H }; }
    applyView();
    const narrow = W < 600;
    const all = [...recs.values()];
    const g = { narrow, banks: [], tok: new Map(), bank: new Map(), trays: [], W, H };
    const pad = narrow ? 10 : 18;
    // --- trays content ---
    const trayOf = (r) => (r.status === 'fragile' ? 'fragile' : isUnchecked(r) ? 'unchecked' : r.level);
    const placed = all.filter((r) => r.placed);
    const waiting = all.filter((r) => !r.placed).sort((a, b) => a.found - b.found);
    const byTray = Object.fromEntries(TRAYS.map((t) => [t, []]));
    for (const r of placed) (byTray[trayOf(r)] || byTray.none).push(r);
    // shared label priority (model.labelRank); the selected device and DC02 stay first so they are always named
    const lr = new Map(); for (const r of placed) { const v = feed.device(r.id); lr.set(r.id, v ? M.labelRank(v, feed.state) : 0); }
    const imp = (r) => (r.id === selected ? 1e9 : 0) + lr.get(r.id);
    for (const t of TRAYS) byTray[t].sort((a, b) => imp(b) - imp(a) || a.short.localeCompare(b.short));

    let sx, sw, top = narrow ? 8 : 40;
    const foot = H - (narrow ? 6 : 10);
    if (!narrow) {
      const bw = Math.round(Math.min(240, Math.max(150, W * 0.22)));
      const g1 = Math.round(Math.min(84, Math.max(34, W * 0.06)));
      const gc = Math.round(Math.min(96, Math.max(72, W * 0.095)));
      const bx = pad, gx = bx + bw + g1 + gc / 2;
      sx = gx + gc / 2 + g1; sw = W - pad - sx;
      g.cols = { bx, bw, gx, gc, sx, sw };
      // banks
      const classes = M.CLASSES.map((c) => ({ ...c, devs: all.filter((r) => r.cls === c.id).sort((a, b) => a.found - b.found) }));
      const cloudTwo = measure('Cloud', 'f2-bank-l') + measure(cloudWordOf(), 'f2-none') + 31 + 22 > bw;
      const cloudH = cloudTwo ? 46 : 34, gap = 8, availH = foot - top - cloudH - gap;
      const inner = bw - 24;
      let bp = 11, heights;
      for (; bp >= 5; bp--) {
        const per = Math.max(1, Math.floor(inner / bp));
        heights = classes.map((c) => 30 + (c.devs.length ? Math.ceil(c.devs.length / per) * bp + 8 : 16));
        if (heights.reduce((a, b) => a + b, 0) + gap * (classes.length - 1) <= availH) break;
      }
      bp = Math.max(bp, 5);
      const per = Math.max(1, Math.floor(inner / bp));
      const used = heights.reduce((a, b) => a + b, 0) + gap * (classes.length - 1);
      const extra = Math.min(30, Math.max(0, (availH - used) / classes.length));
      const gapB = gap + Math.max(0, (availH - used - extra * classes.length) / classes.length);
      let y = top;
      classes.forEach((c, i) => {
        const h = heights[i] + extra;
        const b = { ...c, x: bx, y, w: bw, h, bp };
        g.banks.push(b);
        const dy = y + 30 + extra / 2;
        c.devs.forEach((r, j) => { g.bank.set(r.id, { x: bx + 12 + (j % per) * bp + bp / 2, y: dy + Math.floor(j / per) * bp + bp / 2, s: bp * 0.72, mw: bp * 0.78 }); });
        y += h + gapB;
      });
      g.cloud = { x: bx, y: Math.max(y, foot - cloudH), w: bw, h: cloudH, two: cloudTwo };
      // gate + lane
      const bodyMid = (top + foot) / 2;                      // both columns span top..foot
      const gh = Math.round(Math.min(250, Math.max(110, (foot - top) * 0.42)));
      g.gate = { x: gx - 15, y: Math.round(bodyMid - gh / 2), w: 30, h: gh, cx: gx, cy: bodyMid };
    } else {
      // phone: banks as tiles, a horizontal gate, a lane strip, then shelves (no threads)
      const cols = 3, tw = (W - pad * 2 - 12) / cols, th = 36;
      M.CLASSES.forEach((c, i) => g.banks.push({ ...c, devs: all.filter((r) => r.cls === c.id), x: pad + (i % cols) * (tw + 6), y: top + Math.floor(i / cols) * (th + 6), w: tw, h: th, tile: true }));
      let y = top + 2 * (th + 6) + 12;
      g.cloudLine = { x: pad, y: y - 1 };
      y += 10;
      g.gate = { x: pad, y, w: W - pad * 2 - 76, h: 12, horizontal: true };   // the 76 units on the right hold the end word, "Interrupted" at its longest
      y += 22;
      if (waiting.length) { const lh = Math.min(64, 20 + Math.ceil(waiting.length / Math.floor((W - pad * 2 - 12) / 9)) * 9); g.lane = { x: pad, y, w: W - pad * 2, h: lh }; layLane(waiting, g.lane, g, 18); y += lh + 10; }
      sx = pad; sw = W - pad * 2; top = y;
      g.cols = { sx, sw };
    }
    // --- shelves: fit chips + dots + "+N more"; empty levels fold into one line; the lane takes the space left ---
    const stopNoMatch = byTray.unchecked.length > 0 && [...LEVEL4, 'unknown'].every((t) => !byTray[t].length);
    const emptyLv = stopNoMatch ? [] : [...LEVEL4, 'none'].filter((t) => !byTray[t].length && !(t === 'none' && byTray.unchecked.length));
    const trayList = TRAYS.filter((t) => byTray[t].length);
    const chipH = 24, cg = narrow ? 5 : 6, dp = narrow ? 13 : 16, hh = narrow ? 24 : 28, tp = narrow ? 8 : 10, tg = narrow ? 5 : 8;
    const innerW = sw - tp * 2 - 4;
    const cfg = Object.fromEntries(TRAYS.map((t) => [t, { chipRows: { critical: 3, high: 2, medium: 2, low: 1, unknown: 1, none: 1, unchecked: 1, fragile: 0 }[t], dotRows: Infinity }]));
    if (narrow) for (const t of TRAYS) cfg[t].chipRows = t === 'critical' ? 1 : 0;
    const stub = stopNoMatch ? 44 : 0;
    const emptyH = emptyLv.length ? (narrow ? 24 : 30) : 0;
    let laneReserve = 0;
    if (!narrow && waiting.length) {
      const per14 = Math.max(1, Math.floor((sw - 24) / 15));
      laneReserve = Math.min(Math.max(84, 34 + Math.ceil(waiting.length / per14) * 15 + 8), (foot - top) * 0.62) + tg;
    }
    function fill(t) {
      const list = byTray[t], c = cfg[t];
      const items = []; let row = 0, x = 0, rows = 0, i = 0;
      const chips = [], dots = [];
      const forced = list.filter((r) => r.id === selected);
      let chipRows = Math.max(c.chipRows, forced.length ? 1 : 0);
      // chips
      if (chipRows > 0) {
        rows = list.length ? 1 : 0;
        for (; i < list.length; i++) {
          const r = list[i], w = chipWidth(r);
          if (x + w > innerW) { if (rows >= chipRows) break; rows++; x = 0; }
          chips.push({ r, x, row: rows - 1, w }); x += w + cg;
        }
      }
      const chipBlock = rows * (chipH + cg);
      // dots: critical / pinned always individual
      const rest = list.slice(i);
      const per = Math.max(1, Math.floor((innerW + 4) / dp));
      let need = Math.ceil(rest.length / per);
      const mustShow = rest.filter((r) => isPinned(r)).length;
      let dotRows = need;
      let more = 0;
      if (need > c.dotRows) {
        dotRows = Math.max(c.dotRows, Math.ceil((mustShow + 1) / per));
        const cap = dotRows * per - Math.ceil(70 / dp);
        if (cap < rest.length) { const keep = rest.filter((r, j) => isPinned(r) || j < cap - mustShow); more = rest.length - Math.min(keep.length, cap); }
      }
      let shown = more ? rest.filter(isPinned).concat(rest.filter((r) => !isPinned(r))).slice(0, rest.length - more) : rest;
      shown.forEach((r, j) => dots.push({ r, col: j % per, row: Math.floor(j / per) }));
      const hidden = more ? rest.filter((r) => !shown.includes(r)) : [];
      const dotBlock = dotRows ? dotRows * dp + 2 : 0;
      const body = list.length ? chipBlock + dotBlock + (narrow ? 0 : 4) : 0;
      return { t, chips, dots, hidden, more, per, h: hh + (list.length ? body + (narrow ? 3 : 6) : 0), chipBlock, dotsShown: shown.length };
    }
    const steps = [['none', 'chipRows', 0], ['medium', 'dotRows', 3], ['none', 'dotRows', 2], ['medium', 'chipRows', 1], ['high', 'chipRows', 1], ['medium', 'dotRows', 2], ['none', 'dotRows', 1], ['critical', 'chipRows', 2], ['low', 'chipRows', 0], ['medium', 'dotRows', 1], ['high', 'dotRows', 1], ['low', 'dotRows', 1], ['critical', 'chipRows', 1], ['medium', 'chipRows', 0], ['high', 'chipRows', 0]];
    const availS = foot - top - stub - (emptyH ? emptyH + tg : 0) - laneReserve;
    let fills = trayList.map(fill);
    const total = () => fills.reduce((a, f) => a + f.h, 0) + tg * (fills.length - 1);
    for (const [t, k, v] of steps) { if (total() <= availS) break; if (cfg[t][k] > v) { cfg[t][k] = v; fills = trayList.map(fill); } }
    let y = top + (stub ? stub + 8 : 0);
    const slack = Math.max(0, availS - total());
    const fillCol = !narrow && !laneReserve;
    const ext = fillCol && fills.length ? Math.min(40, slack / fills.length) : 0;
    const nGaps = fills.length - 1 + (emptyH ? 1 : 0);
    const gapE = fillCol && nGaps > 0 ? (slack - ext * fills.length) / nGaps : 0;
    if (stub) g.stub = { x: sx, y: top, w: sw, h: stub };
    for (const f of fills) {
      const tr = { ...f, x: sx, y, w: sw, h: f.h + ext, n: byTray[f.t].length, unsure: byTray[f.t].filter((r) => !r.sure).length };
      g.trays.push(tr);
      const by0 = y + hh + 2;
      for (const c of f.chips) g.tok.set(c.r.id, { mode: 'chip', x: sx + tp + 4 + c.x + c.w / 2, y: by0 + c.row * (chipH + cg) + chipH / 2, w: c.w, h: chipH });
      const dy0 = by0 + f.chipBlock;
      for (const d of f.dots) g.tok.set(d.r.id, { mode: 'dot', x: sx + tp + 4 + d.col * dp + dp / 2, y: dy0 + d.row * dp + dp / 2, w: dp - 4, h: dp - 4, mw: dp - 3.5 });
      if (f.more) {
        const j = f.dotsShown, mx = sx + tp + 4 + (j % f.per) * dp + 2, my = dy0 + Math.floor(j / f.per) * dp + dp / 2;
        tr.moreAt = { x: mx, y: my };
        for (const r of f.hidden) g.tok.set(r.id, { mode: 'hidden', x: mx + 10, y: my, w: 0, h: 0 });
      }
      y += f.h + ext + tg + gapE;
    }
    if (emptyH) { g.emptyLine = { x: sx, y, w: sw, h: emptyH, levels: emptyLv }; y += emptyH + tg; }
    if (!narrow && waiting.length) { g.lane = { x: sx, y, w: sw, h: Math.max(60, foot - y) }; layLane(waiting, g.lane, g, 26); }
    // --- bundled bands: type group -> shelf, width = number of devices ---
    g.bands = [];
    if (!narrow && placed.length) {
      const bIdx = Object.fromEntries(g.banks.map((b, i) => [b.id, i])), tIdx = Object.fromEntries(g.trays.map((t, i) => [t.t, i]));
      const pairs = new Map();
      for (const r of placed) { const t = trayOf(r), key = `${r.cls}|${t}`; if (tIdx[t] == null || bIdx[r.cls] == null) continue; pairs.set(key, (pairs.get(key) || 0) + 1); }
      const list = [...pairs].map(([k, n]) => { const [c, t] = k.split('|'); return { c, t, n, bi: bIdx[c], ti: tIdx[t] }; });
      const perBank = {}, perTray = {}; for (const b of list) { perBank[b.bi] = (perBank[b.bi] || 0) + b.n; perTray[b.ti] = (perTray[b.ti] || 0) + b.n; }
      const tot = list.reduce((a, b) => a + b.n, 0);
      let k = Math.min(2.6, (g.gate.h * 0.9) / tot);
      for (const i in perBank) k = Math.min(k, (g.banks[i].h - 10) / perBank[i]);
      for (const i in perTray) k = Math.min(k, (g.trays[i].h - 8) / perTray[i]);
      const wOf = (n) => Math.max(1.2, n * k);
      const stackAt = (items, cy, key) => { const T = items.reduce((a, b) => a + wOf(b.n), 0); let y0 = cy - T / 2; for (const b of items) { b[key] = y0; y0 += wOf(b.n); } };
      for (const i in perBank) { const bk = g.banks[i]; stackAt(list.filter((b) => b.bi == i).sort((a, b) => a.ti - b.ti), bk.y + bk.h / 2, 'yb'); }
      for (const i in perTray) { const tr = g.trays[i]; stackAt(list.filter((b) => b.ti == i).sort((a, b) => a.bi - b.bi), tr.y + tr.h / 2, 'yt'); }
      stackAt([...list].sort((a, b) => a.ti - b.ti || a.bi - b.bi), g.gate.cy, 'yg');
      for (const b of list) { const bk = g.banks[b.bi], tr = g.trays[b.ti]; g.bands.push({ ...b, w: wOf(b.n), x0: bk.x + bk.w, x1: tr.x }); }
    }
    g.waiting = waiting.length; g.placed = placed.length; g.stopNoMatch = stopNoMatch; g.nUnchecked = byTray.unchecked.length; g.nNone = byTray.none.length; g.sx = sx; g.sw = sw; g.top = top;
    return g;
  }
  const LEVEL4 = ['critical', 'high', 'medium', 'low'];
  function layLane(waiting, lane, g, head) {
    const innerW = lane.w - 12, innerH = lane.h - head - 8;
    let p = g.narrow ? 11 : 24, per, rows;
    for (; p >= 5; p--) { per = Math.max(1, Math.floor(innerW / p)); rows = Math.ceil(waiting.length / per); if (rows * p <= innerH) break; }
    p = Math.max(p, 5); per = Math.max(1, Math.floor(innerW / p));
    const maxN = Math.floor(innerH / p) * per;
    const x0 = lane.x + (lane.w - per * p) / 2;
    waiting.forEach((r, j) => {
      const jj = Math.min(j, maxN - 1);
      g.tok.set(r.id, { mode: j < maxN ? 'lane' : 'hidden', x: x0 + (jj % per) * p + p / 2, y: lane.y + head + Math.floor(jj / per) * p + p / 2, w: p * (p > 14 ? 0.58 : 0.7), h: p * (p > 14 ? 0.58 : 0.7) });
    });
    lane.more = Math.max(0, waiting.length - maxN);
  }

  // ---------- render ----------
  let raf = 0;
  const schedule = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; render(); }); };
  const fmt = (n) => Number(n).toLocaleString('en-IN');
  const sevMark = (l, x, y) => {
    if (l === 'unknown') return `<circle cx="${x}" cy="${y}" r="4.2" fill="url(#${uid}-h-unknown)" stroke="${C.unknown}" stroke-width="1.2"/>`;
    if (l === 'unchecked') return `<circle cx="${x}" cy="${y}" r="4" fill="${C.none}" fill-opacity=".22" stroke="${C.none}" stroke-dasharray="2 1.5"/>`;     // design 3's level shapes: octagon, triangle, diamond, circle
    const c = C[l] || C.none;
    if (l === 'critical') return `<path d="M${x - 2.4},${y - 4.8}h4.8l2.4,2.4v4.8l-2.4,2.4h-4.8l-2.4,-2.4v-4.8z" fill="${c}"/>`;   // design 3: octagon, 25 % cut
    if (l === 'high') return `<path d="M${x},${y - 4.6}L${x + 4.8},${y + 3.8}H${x - 4.8}Z" fill="${c}"/>`;
    if (l === 'medium') return `<path d="M${x},${y - 5}L${x + 5},${y}L${x},${y + 5}L${x - 5},${y}Z" fill="${c}"/>`;   // design 3: diamond
    if (l === 'low') return `<circle cx="${x}" cy="${y}" r="4.2" fill="${c}"/>`;
    if (l === 'fragile') return `<rect x="${x - 4.5}" y="${y - 4.5}" width="9" height="9" rx="2" fill="url(#${uid}-h-fragile)" stroke="${c}" stroke-dasharray="2 1.5"/>`;
    return `<circle cx="${x}" cy="${y}" r="3.8" fill="none" stroke="${C.none}" stroke-width="1.5"/>`;
  };
  function trayLabel(t) {
    if (t === 'none') return 'Nothing found';
    if (t === 'unknown') return 'No score';
    if (t === 'unchecked') return geo?.narrow || W < 600 ? 'Not checked' : 'Not checked for known vulnerabilities';
    if (t === 'fragile') return 'Left alone on purpose';
    return M.LEVEL_LABEL[t];
  }

  function cloudWordOf() { return (feed.meta.services || []).some((x) => x.group === 'Cloud' && x.status === 'live') ? 'Connected' : 'Not connected'; }
  // bank label: the longest whole-word name that fits the measured room, at 13 px then 12 px; never cut mid-word
  const BANK_NAMES = { endpoint: ['Endpoints'], server: ['Servers'], windows: ['Windows'], network: ['Network devices', 'Network'], iot: ['Printers, cameras', 'Printers & cams'], internet: ['Internet-facing', 'Internet'], unknown: ['Not identified', 'Unidentified'] };
  function fitLabel(b, n) {
    const room = b.w - 31 - 10 - (n ? measure(fmt(n), 'f2-bank-n') + 8 : 0);
    const names = BANK_NAMES[b.id] || [b.label];
    for (const cls of ['f2-bank-l', 'f2-bank-l f2-l12']) for (const l of names) if (measure(l, cls) <= room) return { l, cls };
    return { l: names[names.length - 1], cls: 'f2-bank-l f2-l11' };
  }
  function laneNote(ln, n) {
    const room = ln.w - 27 - measure('Being checked', 'f2-lane-l') - 30;
    const long = `${fmt(n)} device${n > 1 ? 's' : ''} · each lands on a shelf when its check ends`, short = `${fmt(n)} device${n > 1 ? 's' : ''}`;
    return measure(long, 'f2-tray-n') <= room ? long : short;
  }
  function renderBg(g) {
    const s = feed.state, live = s.phase.live, ended = !live && s.run.state !== 'idle';
    const prog = Math.max(0, Math.min(1, s.progress));
    const rs = s.run.state, partial = rs === 'partial';
    const stopped = ['stopped', 'interrupted', 'failed', 'imported'].includes(rs);   // a run that did not finish on its own: the gate fills to the share checked
    const endWord = { stopped: 'Stopped', partial: 'Finished, partly', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Not read' }[rs] || 'Done';
    const nFragile = [...recs.values()].filter((r) => r.status === 'fragile').length, nChecked = g.placed - nFragile;
    const cloudWord = cloudWordOf();
    const fillP = M.barShare(s);   // one rule for every gate and bar (js/model.js): a stopped run fills only to the share checked
    let bg = '', gate = '', lab = '';
    const noDevs = ended && M.totals(s).devices == null;        // the run never listed devices: every empty word reads "not checked", never "None"
    if (!g.narrow) {
      const { bx, bw, gx, sx, sw } = g.cols;
      const nets = M.networksOf(feed.meta, s).filter((n) => n.id !== 'external' && n.id !== 'other').length;   // networks only: the other-addresses and internet-facing buckets are not networks
      lab += `<text class="f2-cap" x="${bx}" y="22">Found by type${nets ? `<tspan class="f2-cap-dim"> · ${nets} network${nets > 1 ? 's' : ''}</tspan>` : live ? '<tspan class="f2-cap-dim"> · looking</tspan>' : ''}</text>`;
      lab += `<text class="f2-cap" x="${gx}" y="22" text-anchor="middle">Scan</text>`;
      lab += `<text class="f2-cap" x="${sx}" y="22">Worst level per device</text>`;
      bg += `<ellipse cx="${gx}" cy="${g.gate.cy}" rx="${Math.min(260, W * 0.24)}" ry="${Math.min(240, H * 0.42)}" fill="url(#${uid}-glow)"/>`;
      for (const b of g.banks) {
        const n = b.devs.length;
        bg += `<rect class="f2-region${n ? '' : ' empty'}" x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="10"/>`;
        lab += `<g class="f2-bank-h${n ? '' : ' empty'}"><svg x="${b.x + 9}" y="${b.y + 7}" width="16" height="16" viewBox="0 0 24 24" class="f2-ic">${ICONS[b.id] || ''}</svg>
          ${(() => { const f = fitLabel(b, n); return `<text class="${f.cls}" x="${b.x + 31}" y="${b.y + 20}">${esc(f.l)}</text>`; })()}
          <text class="f2-bank-n" x="${b.x + b.w - 10}" y="${b.y + 21}" text-anchor="end">${n ? fmt(n) : ''}</text></g>`;
        if (!n) lab += `<g transform="translate(${b.x + 20},${b.y + 37})" opacity=".45">${glyphSVG({ status: 'checking', placed: false }, 9, b.id).replace(new RegExp(C.checking, 'g'), C.none)}</g><text class="f2-none" x="${b.x + 32}" y="${b.y + 41}">${ended ? (noDevs ? 'Not checked in this scan' : 'None found') : 'None found yet'}</text>`;
      }
      const cl = g.cloud;
      bg += `<rect class="f2-region cloud" x="${cl.x}" y="${cl.y}" width="${cl.w}" height="${cl.h}" rx="10"/>`;
      lab += `<svg x="${cl.x + 9}" y="${cl.y + 9}" width="16" height="16" viewBox="0 0 24 24" class="f2-ic dim">${ICONS.cloud}</svg><text class="f2-bank-l dim" x="${cl.x + 31}" y="${cl.y + 22}">Cloud</text>${cl.two ? `<text class="f2-none" x="${cl.x + 31}" y="${cl.y + 37}">${cloudWord}</text>` : `<text class="f2-none" x="${cl.x + cl.w - 10}" y="${cl.y + 22}" text-anchor="end">${cloudWord}</text>`}`;
      // gate
      const gt = g.gate, fh = gt.h * fillP;
      gate += `<rect x="${gt.x - 6}" y="${gt.y - 6}" width="${gt.w + 12}" height="${gt.h + 12}" rx="${(gt.w + 12) / 2}" class="f2-gate-ring${live ? ' live' : ''}"/>`;
      gate += `<rect x="${gt.x}" y="${gt.y}" width="${gt.w}" height="${gt.h}" rx="${gt.w / 2}" class="f2-gate"/>`;
      gate += `<g clip-path="url(#${uid}-gclip)"><rect class="f2-gate-fill${ended ? ' done' : ''}${stopped ? ' stopped' : ''}" x="${gt.x}" y="${gt.y + gt.h - fh}" width="${gt.w}" height="${fh}" fill="url(#${uid}-gfill)"/></g>`;
      // the end word is sized for the slot between the banks and the shelves: the longest word ("Interrupted") steps down a size until it fits
      const word = ended ? endWord : s.progressKnown === false ? 'Scanning' : `${Math.round(prog * 100)}%`, room = sx - bx - bw - 12;
      const wcls = ['f2-gate-n', 'f2-gate-n long', 'f2-gate-n sm'].find((c) => measure(word, c) <= room) || 'f2-gate-n sm';
      lab += `<text class="${wcls}" x="${gt.cx}" y="${gt.y + gt.h + 26}" text-anchor="middle">${word}</text>`;
      const sub = s.run.state === 'idle' ? 'Waiting to start' : g.waiting ? `${fmt(g.waiting)} being checked` : [nChecked - g.nUnchecked ? `${fmt(nChecked - g.nUnchecked)} checked` : '', g.nUnchecked ? `${fmt(g.nUnchecked)} not checked` : '', nFragile ? `${nFragile} left alone` : ''].filter(Boolean).join(' · ');
      lab += `<text class="f2-none" x="${gt.cx}" y="${gt.y + gt.h + 43}" text-anchor="middle">${sub}</text>`;
      // lane: a wide grid under the shelves while devices are being checked
      const ln = g.lane;
      if (ln) {
        bg += `<rect class="f2-lane" x="${ln.x}" y="${ln.y}" width="${ln.w}" height="${ln.h}" rx="10"/>`;
        lab += `<g class="f2-lane-h"><circle class="f2-live" cx="${ln.x + 16}" cy="${ln.y + 15}" r="3.5"/><text class="f2-lane-l" x="${ln.x + 27}" y="${ln.y + 19}">Being checked</text><text class="f2-tray-n" x="${ln.x + ln.w - 12}" y="${ln.y + 19}" text-anchor="end">${laneNote(ln, g.waiting)}</text></g>`;
        if (ln.more) lab += `<text class="f2-none" x="${ln.x + ln.w - 12}" y="${ln.y + ln.h - 7}" text-anchor="end">+${ln.more} more</text>`;
      }
      // bands: devices from each type to each shelf, width = count
      G.bands.innerHTML = g.bands.map((b) => {
        const gx = gt.cx, k1 = (gx - b.x0) * 0.5, k2 = (b.x1 - gx) * 0.5, w = b.w;
        const col = C[b.t] || C.none, op = LEVEL4.includes(b.t) ? 0.2 : 0.12;
        return `<path d="M${b.x0},${b.yb}C${b.x0 + k1},${b.yb} ${gx - k1},${b.yg} ${gx},${b.yg}C${gx + k2},${b.yg} ${b.x1 - k2},${b.yt} ${b.x1},${b.yt}V${b.yt + w}C${b.x1 - k2},${b.yt + w} ${gx + k2},${b.yg + w} ${gx},${b.yg + w}C${gx - k1},${b.yg + w} ${b.x0 + k1},${b.yb + w} ${b.x0},${b.yb + w}Z" fill="${col}" fill-opacity="${op}"><title>${b.n}</title></path>`;
      }).join('');
    } else {
      for (const b of g.banks) {
        const n = b.devs.length;
        bg += `<rect class="f2-region${n ? '' : ' empty'}" x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="9"/>`;
        lab += `<g class="f2-bank-h${n ? '' : ' empty'}"><g transform="translate(${b.x + 12},${b.y + 12})">${glyphSVG({ status: 'done', placed: true, level: 'none' }, 9, b.id, 11)}</g>
          <text class="f2-bank-n sm" x="${b.x + b.w - 8}" y="${b.y + 16}" text-anchor="end">${n ? fmt(n) : noDevs ? '—' : (ended ? 'None' : '0')}</text><text class="f2-bank-l sm" x="${b.x + 7}" y="${b.y + 29}">${esc(PHONE[b.id])}</text></g>`;
      }
      G.bands.innerHTML = '';
      lab += `<text class="f2-none" x="${g.cloudLine.x}" y="${g.cloudLine.y}">Cloud: ${cloudWord.toLowerCase()}</text>`;
      const gt = g.gate, fw = gt.w * fillP;
      gate += `<rect x="${gt.x}" y="${gt.y}" width="${gt.w}" height="${gt.h}" rx="${gt.h / 2}" class="f2-gate"/>`;
      gate += `<g clip-path="url(#${uid}-gclip)"><rect class="f2-gate-fill${ended ? ' done' : ''}${stopped ? ' stopped' : ''}" x="${gt.x}" y="${gt.y}" width="${fw}" height="${gt.h}" fill="url(#${uid}-gfill-h)"/></g>`;
      lab += `<text class="f2-gate-n sm" x="${W - 10}" y="${gt.y + 11}" text-anchor="end">${ended ? (partial ? 'Partly' : endWord) : s.progressKnown === false ? 'Scanning' : `${Math.round(prog * 100)}%`}</text>`;
      if (g.lane) { bg += `<rect class="f2-lane" x="${g.lane.x}" y="${g.lane.y}" width="${g.lane.w}" height="${g.lane.h}" rx="8"/>`; lab += `<text class="f2-lane-l" x="${g.lane.x + 8}" y="${g.lane.y + 13}">Being checked · ${fmt(g.waiting)}</text>`; }
    }
    // shelves
    if (g.stub) {
      const stubTitle = (n) => (M.matchingRan(s) ? (n ? 'No known vulnerabilities matched' : 'No known vulnerabilities matched in this run') : 'Not checked for known vulnerabilities');   // an unchecked area never reads as "none matched"
      bg += `<rect class="f2-stub" x="${g.stub.x}" y="${g.stub.y}" width="${g.stub.w}" height="${g.stub.h}" rx="10"/>`;
      lab += `<text class="f2-stub-t" x="${g.stub.x + 14}" y="${g.stub.y + 19}">${stubTitle(g.narrow)}</text><text class="f2-none" x="${g.stub.x + 14}" y="${g.stub.y + 35}">${esc(M.capFirst(M.uncheckedWhy(s)))}.${g.narrow || M.ON_LAN ? '' : ' Run a full scan to see them.'}</text>`;
    }
    const noneYet = !g.placed && !g.stub;
    for (const t of g.trays) {
      const col = C[t.t] || C.none;   // unknown = COLORS.unknown
      bg += `<rect class="f2-tray${t.n ? '' : ' empty'}" x="${t.x}" y="${t.y}" width="${t.w}" height="${t.h}" rx="10"/>`;
      if (t.n) bg += `<rect x="${t.x}" y="${t.y + 8}" width="3" height="${Math.max(10, t.h - 16)}" rx="1.5" fill="${col}" opacity="${LEVEL4.includes(t.t) ? 0.9 : 0.5}"/>`;
      const word = trayLabel(t.t);
      lab += `<g class="f2-tray-h${t.n ? '' : ' empty'}">${sevMark(t.t, t.x + 17, t.y + (g.narrow ? 12 : 15))}<text class="f2-tray-l" x="${t.x + 29}" y="${t.y + (g.narrow ? 16.5 : 19)}" style="fill:${LEVEL4.includes(t.t) ? col : 'var(--steel)'}">${esc(word)}</text>
        <text class="f2-tray-n" x="${t.x + t.w - 12}" y="${t.y + (g.narrow ? 16.5 : 19)}" text-anchor="end">${t.n ? `${fmt(t.n)} device${t.n > 1 ? 's' : ''}${t.unsure && LEVEL4.includes(t.t) ? `<tspan class="f2-tray-u"> · ${t.unsure} not confirmed</tspan>` : ''}` : (noneYet || feed.state.phase.live ? 'none yet' : 'none')}</text></g>`;
      if (t.more) lab += `<g class="f2-more" data-more="${t.t}"><rect x="${t.moreAt.x}" y="${t.moreAt.y - 8}" width="62" height="16" rx="8"/><text x="${t.moreAt.x + 31}" y="${t.moreAt.y + 3.5}" text-anchor="middle">+${t.more} more</text></g>`;
    }
    if (g.emptyLine) {
      const e = g.emptyLine, cy = e.y + e.h / 2;
      bg += `<rect class="f2-tray empty" x="${e.x}" y="${e.y}" width="${e.w}" height="${e.h}" rx="10"/>`;
      let x = e.x + 14;
      const yet = live || s.run.state === 'idle', head = yet ? 'None yet:' : 'None:', room = e.x + e.w - 14;
      if (noDevs) lab += `<text class="f2-tray-n" x="${x}" y="${cy + 4}">Not checked in this scan</text>`;
      else {
        const words = e.levels.map(trayLabel), full = measure(head, 'f2-tray-n') + 12 + words.reduce((n, w) => n + 13 + measure(w, 'f2-empty-l') + 14, 0) - 14;
        if (x + full <= room) {
          lab += `<text class="f2-tray-n" x="${x}" y="${cy + 4}">${head}</text>`;
          x += measure(head, 'f2-tray-n') + 12;
          e.levels.forEach((t, i) => { lab += `${sevMark(t, x + 4, cy)}<text class="f2-empty-l" x="${x + 13}" y="${cy + 4}" style="fill:${LEVEL4.includes(t) ? C[t] : 'var(--steel)'}">${esc(words[i])}</text>`; x += 13 + measure(words[i], 'f2-empty-l') + 14; });
        } else lab += `<text class="f2-tray-n" x="${x}" y="${cy + 4}">${yet ? 'None yet at the other levels' : 'None at the other levels'}</text>`;     // too narrow for the list: one short sentence
      }
    }
    G.bg.innerHTML = bg; G.gatel.innerHTML = gate; G.labels.innerHTML = lab;
    const clip = svg.querySelector('.f2-gclip'); const gt = g.gate;
    clip.setAttribute('x', gt.x); clip.setAttribute('y', gt.y); clip.setAttribute('width', gt.w); clip.setAttribute('height', gt.h); clip.setAttribute('rx', Math.min(gt.w, gt.h) / 2);
    gateFill = G.gatel.querySelector('.f2-gate-fill'); gateText = G.labels.querySelector('.f2-gate-n');
  }
  let gateFill = null, gateText = null;

  function tokenContent(r, p) {
    if (p.mode === 'chip') {
      const w = p.w, h = p.h, pt = paint(r), c = pt.ink;
      const sure = r.level === 'none' || r.sure;
      const cnt = r.cves ? String(r.cves) : '';
      const maxText = w - 24 - 8 - cntW(r) - (r.kev ? 13 : 0) - 6;
      let nm = r.short;
      if (textW(nm) > maxText) { while (nm.length > 2 && textW(nm + '…') > maxText) nm = nm.slice(0, -1); nm += '…'; }
      const x = w / 2 - 9;
      return `<rect class="f2-hit" x="${-w / 2}" y="${-h / 2}" width="${w}" height="${h}" rx="7" style="fill:${r.level === 'none' ? 'var(--ear)' : c}" fill-opacity="${r.level === 'none' ? 0.7 : sure ? 0.16 : 0.04}" stroke="${c}" stroke-opacity="${sure ? 0.55 : 0.85}" stroke-width="1" ${sure ? '' : 'stroke-dasharray="3 2"'}/>
        <g transform="translate(${-w / 2 + 13},0)">${glyphSVG(r, 10, r.cls, 12)}</g>
        <text class="f2-chip-t" x="${-w / 2 + 24}" y="4">${esc(nm)}</text>
        ${r.kev ? `<g transform="translate(${x},0)"><circle r="4.2" fill="none" stroke="${C.critical}" stroke-width="1.2"/><circle r="1.6" fill="${C.critical}"/></g>` : ''}
        ${cnt ? `<text class="f2-chip-n" x="${r.kev ? x - 8 : x + 3}" y="4" text-anchor="end" fill="${c}">${cnt}</text>` : ''}`;
    }
    const s = p.mode === 'lane' ? Math.max(5, p.w) : Math.min(10.5, (p.mw || 12.5) * 0.85);
    return `<rect class="f2-hit" x="${-s}" y="${-s}" width="${2 * s}" height="${2 * s}" fill="transparent"/>${glyphSVG(r, s, r.cls, p.mode === 'lane' ? s * 1.2 : p.mw || 12.5)}`;
  }

  function render() {
    if (!el.isConnected) return;
    const g = geo = layout();
    renderBg(g);
    const anim = !reduced();
    const seen = new Set();
    for (const r of recs.values()) {
      seen.add(r.id);
      const p = g.tok.get(r.id);
      // token
      if (!r.tokEl) { r.tokEl = mk('g', { class: 'f2-tok', 'data-id': r.id }, G.tokens); if (r.fresh && anim && p) { r.tokEl.style.transform = `translate(${p.x}px,${p.y}px) scale(.3)`; r.tokEl.style.opacity = '0'; void r.tokEl.getBoundingClientRect(); } }
      if (p) {
        const key = `${p.mode}|${r.cls}|${r.level}|${r.sure}|${r.status}|${r.placed}|${r.kev}|${r.short}|${r.cves}|${Math.round(p.w)}`;
        if (key !== r.key) { r.tokEl.innerHTML = p.mode === 'hidden' ? '' : tokenContent(r, p); r.key = key; }
        r.tokEl.style.transform = `translate(${p.x}px,${p.y}px)`;
        r.tokEl.style.opacity = p.mode === 'hidden' ? '0' : '1';
        r.tokEl.classList.toggle('lane', p.mode === 'lane');
        if (r.ping && p.mode === 'lane' && anim) { r.tokEl.classList.remove('ping'); void r.tokEl.getBoundingClientRect(); r.tokEl.classList.add('ping'); }
      }
      r.ping = false;
      // bank dot
      const b = g.bank.get(r.id);
      if (b) {
        if (!r.bankEl) { r.bankEl = mk('g', { class: 'f2-bd' }, G.bankdots); if (r.fresh && anim) { r.bankEl.style.transform = `translate(${b.x}px,${b.y}px) scale(.3)`; r.bankEl.style.opacity = '0'; void r.bankEl.getBoundingClientRect(); } }
        const bkey = `${r.cls}|${r.level}|${r.sure}|${r.status}|${r.placed}|${b.s}`;
        if (bkey !== r.bkey) { r.bankEl.innerHTML = glyphSVG(r, b.s, r.cls, b.mw); r.bkey = bkey; }
        r.bankEl.style.transform = `translate(${b.x}px,${b.y}px)`; r.bankEl.style.opacity = '1';
      } else if (r.bankEl) { r.bankEl.remove(); r.bankEl = null; r.bkey = null; }
      r.fresh = false;
      // thread: drawn once when the device lands, then faded
      if (b && p && r.placed && !g.narrow && p.mode !== 'hidden') {
        const d = threadD(b, p, g);
        if (!r.thrEl) { r.thrEl = mk('path', { class: 'f2-thr', fill: 'none', pathLength: 1 }, G.threads); }
        r.thrEl.setAttribute('d', d);
        r.thrEl.setAttribute('stroke', r.status === 'fragile' || r.level === 'none' ? C.none : C[r.level]);
        if (r.redraw && anim) {
          const t = r.thrEl; t.classList.remove('faded', 'drawn'); t.classList.add('draw'); void t.getBoundingClientRect(); t.classList.add('drawn');
          later(() => { t.classList.add('faded'); t.classList.remove('draw', 'drawn'); }, 700);
        } else if (!r.thrEl.classList.contains('draw')) r.thrEl.classList.add('faded');
      } else if (r.thrEl) { r.thrEl.remove(); r.thrEl = null; }
      r.redraw = false;
    }
    for (const [id, r] of recs) if (!seen.has(id)) { r.tokEl?.remove(); r.bankEl?.remove(); r.thrEl?.remove(); recs.delete(id); }
    renderLegend(g);
    for (const id of marked) if (!recs.has(id)) marked.delete(id);
    paintMarks();
  }
  function threadD(b, p, g) {
    const gt = g.gate, ex = p.mode === 'chip' ? p.x - p.w / 2 - 1 : p.x - 6;
    const gy = gt.cy + Math.max(-gt.h * 0.38, Math.min(gt.h * 0.38, (b.y - gt.cy) * 0.1 + (p.y - gt.cy) * 0.12));
    const k1 = (gt.cx - b.x) * 0.55, k2 = (ex - gt.cx) * 0.5;
    return `M${b.x + 4},${b.y}C${b.x + k1},${b.y} ${gt.cx - k1 * 0.6},${gy} ${gt.cx},${gy}C${gt.cx + k2},${gy} ${ex - k2},${p.y} ${ex},${p.y}`;
  }

  // selection + hover marks
  let marked = new Set();
  function paintMarks() {
    G.fx.querySelectorAll('.f2-sel,.f2-hov,.f2-foc').forEach((e) => e.remove());
    const want = new Set([selected, hovered].filter(Boolean));
    for (const id of new Set([...marked, ...want])) {     // touch only the devices whose marks change
      const r = recs.get(id); if (!r) continue;
      r.tokEl?.classList.toggle('sel', id === selected);
    }
    marked = want;
    clearTimeout(thrTimer); thrTimer = setTimeout(paintThreads, 64);   // the cyan thread follows ~4 frames after a click, so the click answers first
    const ring = (id, cls) => {
      const p = geo?.tok.get(id); if (!p || p.mode === 'hidden') return;
      if (p.mode === 'chip') mk('rect', { class: cls, x: p.x - p.w / 2 - 3, y: p.y - p.h / 2 - 3, width: p.w + 6, height: p.h + 6, rx: 9 }, G.fx);
      else mk('circle', { class: cls, cx: p.x, cy: p.y, r: Math.max(7, p.w * 0.85) }, G.fx);
      const b = geo.bank.get(id); if (b && cls === 'f2-sel') mk('circle', { class: cls, cx: b.x, cy: b.y, r: Math.max(5, b.s * 0.9) }, G.fx);
    };
    if (hovered && hovered !== selected) ring(hovered, 'f2-hov');
    if (selected) ring(selected, 'f2-sel');
    paintFocus();
  }
  let thrTimer = 0, thrSel = null;
  function paintThreads() {
    if (thrSel && thrSel !== selected) { const o = recs.get(thrSel); o?.thrEl?.classList.remove('hot', 'selthr'); }
    thrSel = selected;
    const sel = selected && recs.get(selected);
    if (sel?.thrEl) { sel.thrEl.classList.add('hot', 'selthr'); if (G.threads.lastChild !== sel.thrEl) G.threads.appendChild(sel.thrEl); }
  }
  function renderLegend(g) {
    const sw = (r, cls = 'endpoint') => `<svg viewBox="-9 -8 18 16" width="18" height="16" aria-hidden="true">${glyphSVG(r, 10, cls)}</svg>`;
    const html = `<span>${sw({ placed: true, status: 'done', level: 'high', sure: true })}Solid: confirmed</span>
      <span>${sw({ placed: true, status: 'done', level: 'high', sure: false })}Hatched: not confirmed</span>
      <span>${sw({ placed: false, status: 'checking' })}Outline: still being checked</span>
      ${g.nNone || !g.nUnchecked ? `<span>${sw({ placed: true, status: 'done', level: 'none' })}Grey: nothing found</span>` : ''}
      ${g.nUnchecked ? `<span>${sw({ placed: true, status: 'not-checked', level: 'none' })}Dashed grey: not checked for known vulnerabilities</span>` : ''}
      <span>Colour: worst problem (CVE or finding)</span>
      ${g.narrow ? '' : `<span><svg viewBox="-6 -6 12 12" width="12" height="12" aria-hidden="true"><circle r="4.2" fill="none" stroke="${C.critical}" stroke-width="1.2"/><circle r="1.6" fill="${C.critical}"/></svg>Known exploited (CISA KEV)</span>
      <span>Number on a device: its known vulnerabilities (CVE)</span>
      <span><svg viewBox="0 0 22 12" width="22" height="12" aria-hidden="true"><path d="M0,2C8,2 14,5 22,5V9C14,9 8,11 0,11Z" fill="${C.medium}" fill-opacity=".35"/></svg>Band width: number of devices</span>`}`;
    const lk = `${g.narrow}|${!!g.nNone}|${!!g.nUnchecked}`;
    if (legend.dataset.k !== lk) { legend.innerHTML = html; legend.dataset.k = lk; }
  }

  // ---------- zoom and pan by viewBox (Ctrl/⌘ + scroll or pinch; drag to pan when zoomed; double-click resets) ----------
  let view = { x: 0, y: 0, w: 0, h: 0, W: 0, H: 0 };
  const zoomed = () => view.w < view.W - 0.5;
  function applyView() {
    svg.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
    resetBtn.hidden = !zoomed();
    svg.classList.toggle('zoomed', zoomed());
  }
  const toLocal = (cx, cy) => { const rc = svg.getBoundingClientRect(); return [view.x + (cx - rc.left) * view.w / rc.width, view.y + (cy - rc.top) * view.h / rc.height, view.w / rc.width]; };
  function zoomAt(cx, cy, f) {
    const [lx, ly] = toLocal(cx, cy);
    const w = Math.min(view.W, Math.max(view.W / 3, view.w / f)), k = w / view.w, h = view.h * k;
    view.x = clampX(lx - (lx - view.x) * k, w); view.y = clampY(ly - (ly - view.y) * k, h); view.w = w; view.h = h;
    applyView(); paintMarks();
  }
  const clampX = (x, w) => Math.max(0, Math.min(view.W - w, x)), clampY = (y, h) => Math.max(0, Math.min(view.H - h, y));
  const resetView = () => { view = { ...view, x: 0, y: 0, w: view.W, h: view.H }; applyView(); };
  const onWheel = (e) => { if (!(e.ctrlKey || e.metaKey) || geo?.narrow) return; e.preventDefault(); goHint(); hideTip(); zoomAt(e.clientX, e.clientY, Math.exp(-e.deltaY * 0.0025)); };
  let drag = null, dragged = false;
  const onDown = (e) => { dragged = false; if (zoomed() && e.button === 0) drag = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y }; };
  const onUp = () => { drag = null; };
  const onDbl = () => { if (zoomed()) resetView(); };

  // ---------- picking, tooltip, click ----------
  function nearest(clientX, clientY) {
    if (!geo) return null;
    const [x, y, k] = toLocal(clientX, clientY);
    let best = null, bd = 24 * k;
    for (const [id, p] of geo.tok) {
      if (p.mode === 'hidden') continue;
      const dx = Math.max(0, Math.abs(x - p.x) - p.w / 2), dy = Math.max(0, Math.abs(y - p.y) - p.h / 2);
      const d = Math.hypot(dx, dy) - (p.mode === 'chip' ? 0.5 : 0); if (d < bd) { bd = d; best = id; }
    }
    for (const [id, b] of geo.bank) { const d = Math.hypot(x - b.x, y - b.y) - b.s / 2; if (d < bd - 2) { bd = d; best = id; } }
    return best;
  }
  function showTip(id, cx, cy) {
    const v = feed.device(id), r = recs.get(id); if (!v || !r) return hideTip();
    const cls = M.CLASSES.find((c) => c.id === r.cls);
    const lvl = r.status === 'fragile' ? 'Left alone on purpose' : (!r.placed ? 'Still being checked' : r.level === 'none' ? (r.status === 'not-checked' ? `Not checked for known vulnerabilities${r.nover ? `: ${r.nover}` : ''}` : 'Nothing found') : `${M.LEVEL_LABEL[r.level]}${r.sure ? '' : ', not confirmed'}`);
    tip.innerHTML = `<b>${esc(r.name)}</b><div class="mono">${esc(v.ip)}</div>
      <div class="r"><span>Type</span><span>${esc(cls ? cls.one : 'Device')}</span></div>
      <div class="r"><span>Worst</span><span>${esc(lvl)}</span></div>
      ${r.status === 'not-checked' ? `<div class="r"><span>Known vulnerabilities</span><span>${r.nover ? `not checked: ${r.nover}` : 'not checked'}</span></div>` : r.placed && r.status !== 'fragile' ? `<div class="r"><span>Known vulnerabilities</span><span class="mono">${r.cves}</span></div>` : ''}
      ${r.kev ? '<div class="r"><span>Known exploited</span><span>Yes (CISA KEV)</span></div>' : ''}`;
    // NEXT 399: inside the window and clear of the open device panel, the nav column and the key card, on every edge
    const avoid = [...document.querySelectorAll(M.TIP_AVOID)].map((e) => e.getBoundingClientRect()).filter((r) => r.width && r.height);
    const de = document.documentElement, spot = M.tipSpot({ cx, cy, w: tip.offsetWidth, h: tip.offsetHeight, vw: de.clientWidth, vh: de.clientHeight, avoid });
    tip.style.left = `${spot.left + window.scrollX}px`;
    tip.style.top = `${spot.top + window.scrollY}px`;
    tip.classList.add('on');
  }
  function hideTip() { cancelAnimationFrame(tipRaf); if (tip.classList.contains('on')) tip.classList.remove('on'); }
  const goHint = () => { if (!hint.classList.contains('gone')) hint.classList.add('gone'); };
  const onMove = (e) => {
    if (drag) {
      const [, , k] = toLocal(e.clientX, e.clientY), dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (dragged || Math.hypot(dx, dy) > 4) { dragged = true; view.x = clampX(drag.vx - dx * k, view.w); view.y = clampY(drag.vy - dy * k, view.h); applyView(); hideTip(); paintMarks(); return; }
    }
    goHint();
    const id = nearest(e.clientX, e.clientY);
    svg.style.cursor = id ? 'pointer' : (e.target.closest('.f2-more') ? 'pointer' : 'default');
    clearTimeout(hoverT);                                   // hover ring + tooltip wait 90 ms, so a click never pays for them
    if (id) { const cx = e.clientX, cy = e.clientY; hoverT = setTimeout(() => { if (id !== hovered) { hovered = id; paintMarks(); } showTip(id, cx, cy); }, 90); }
    else { if (hovered) { hovered = null; paintMarks(); } hideTip(); }
  };
  let tipRaf = 0, hoverT = 0;
  const onLeave = () => { clearTimeout(hoverT); hovered = null; hideTip(); paintMarks(); };
  const onClick = (e) => {
    if (dragged) { dragged = false; return; }
    goHint();
    const id = nearest(e.clientX, e.clientY);
    if (id) { clearTimeout(hoverT); hideTip(); ctx.openDevice(id); return; }
    if (e.target.closest('.f2-more')) location.hash = '#/devices';
  };
  svg.addEventListener('pointermove', onMove);
  svg.addEventListener('pointerleave', onLeave);
  svg.addEventListener('click', onClick);
  svg.addEventListener('wheel', onWheel, { passive: false });
  svg.addEventListener('pointerdown', onDown); window.addEventListener('pointerup', onUp); svg.addEventListener('dblclick', onDbl);
  resetBtn.addEventListener('click', resetView);
  const onKey = () => goHint();
  window.addEventListener('keydown', onKey, { once: true });


  // ---------- keyboard: Tab reaches the diagram; arrows move between devices; Enter opens; Escape clears ----------
  // Two columns: banks (left) and shelves + waiting lane (right). Left/Right move inside a shelf or bank (and cross to the same
  // device in the other column at the edge); Up/Down move to the next shelf or bank, landing on the nearest device by x.
  let foc = null, kbOn = false, ptr = false;     // foc = { id, kind: 'shelf' | 'bank' }
  function kbGroups(kind) {
    if (!geo) return [];
    const out = [];
    if (kind === 'bank') {
      for (const b of geo.banks) { const ids = (b.devs || []).map((r) => r.id).filter((id) => geo.bank.has(id)); if (ids.length) out.push({ name: b.label, ids }); }
      return out;
    }
    for (const t of geo.trays) {
      const ids = [...t.chips.map((c) => c.r.id), ...t.dots.map((d) => d.r.id)].filter((id) => geo.tok.get(id) && geo.tok.get(id).mode !== 'hidden');
      if (ids.length) out.push({ name: trayLabel(t.t), ids });
    }
    const lane = [...geo.tok].filter(([, p]) => p.mode === 'lane').sort((a, b) => a[1].y - b[1].y || a[1].x - b[1].x).map(([id]) => id);
    if (lane.length) out.push({ name: 'Being checked', ids: lane });
    return out;
  }
  const kbPos = (id, kind) => (kind === 'bank' ? geo.bank.get(id) : geo.tok.get(id));
  function say(f) {
    const r = recs.get(f.id), v = feed.device(f.id); if (!r || !v) return;
    const lvl = r.status === 'fragile' ? 'Left alone on purpose' : (!r.placed ? 'Still being checked' : r.level === 'none' ? (r.status === 'not-checked' ? `Not checked for known vulnerabilities${r.nover ? `: ${r.nover}` : ''}` : 'Nothing found') : `${M.LEVEL_LABEL[r.level]}${r.sure ? '' : ', not confirmed'}`);
    const grp = kbGroups(f.kind).find((g) => g.ids.includes(f.id)), cls = M.CLASSES.find((c) => c.id === r.cls);
    const where = f.kind === 'bank' ? `in ${cls ? cls.label : 'its group'}` : `on shelf ${grp ? grp.name : lvl}`;
    live.textContent = `${r.name}, level: ${lvl}. ${where.charAt(0).toUpperCase() + where.slice(1)}${grp ? `, ${grp.ids.indexOf(f.id) + 1} of ${grp.ids.length}` : ''}. Press Enter to open.`;
  }
  function setFoc(f) { foc = f; kbOn = !!f; paintMarks(); if (f) say(f); else live.textContent = ''; }
  function paintFocus() {
    if (!kbOn || !foc || !geo) return;
    const p = kbPos(foc.id, foc.kind); if (!p || p.mode === 'hidden') return;
    if (foc.kind === 'bank') mk('circle', { class: 'f2-foc', cx: p.x, cy: p.y, r: Math.max(7, p.s * 0.9 + 2) }, G.fx);
    else if (p.mode === 'chip') mk('rect', { class: 'f2-foc', x: p.x - p.w / 2 - 5, y: p.y - p.h / 2 - 5, width: p.w + 10, height: p.h + 10, rx: 11 }, G.fx);
    else mk('circle', { class: 'f2-foc', cx: p.x, cy: p.y, r: Math.max(9, p.w * 0.85 + 2) }, G.fx);
  }
  function kbStart() {
    const sel = selected && geo?.tok.get(selected) && geo.tok.get(selected).mode !== 'hidden' ? { id: selected, kind: 'shelf' } : null;
    if (sel) return sel;
    const g0 = kbGroups('shelf')[0] || null; if (g0) return { id: g0.ids[0], kind: 'shelf' };
    const b0 = kbGroups('bank')[0]; return b0 ? { id: b0.ids[0], kind: 'bank' } : null;
  }
  function kbMove(key) {
    if (!foc || !geo) return kbStart();
    const groups = kbGroups(foc.kind), gi = groups.findIndex((g) => g.ids.includes(foc.id));
    if (gi < 0) return kbStart();
    const grp = groups[gi], i = grp.ids.indexOf(foc.id), other = foc.kind === 'bank' ? 'shelf' : 'bank';
    if (key === 'ArrowRight' || key === 'ArrowLeft') {
      const j = i + (key === 'ArrowRight' ? 1 : -1);
      if (j >= 0 && j < grp.ids.length) return { id: grp.ids[j], kind: foc.kind };
      const edge = (key === 'ArrowLeft' && foc.kind === 'shelf') || (key === 'ArrowRight' && foc.kind === 'bank');   // cross to the same device in the other column
      if (edge && kbGroups(other).some((g) => g.ids.includes(foc.id))) return { id: foc.id, kind: other };
      return foc;
    }
    const gj = gi + (key === 'ArrowDown' ? 1 : -1);
    if (gj < 0 || gj >= groups.length) return foc;
    const cur = kbPos(foc.id, foc.kind).x; let best = groups[gj].ids[0], bd = Infinity;
    for (const id of groups[gj].ids) { const d = Math.abs(kbPos(id, foc.kind).x - cur); if (d < bd) { bd = d; best = id; } }
    return { id: best, kind: foc.kind };
  }
  const onKbKey = (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key.startsWith('Arrow')) {
      e.preventDefault(); goHint(); hideTip();
      const f = kbMove(e.key); if (f) setFoc(f);
    } else if (e.key === 'Enter' || e.key === ' ') {
      if (foc && foc.id) { e.preventDefault(); hideTip(); ctx.openDevice(foc.id); }
    } else if (e.key === 'Escape') { setFoc(null); }       // not stopped: the frame still closes its drawer
  };
  const onFocus = () => { if (ptr) return; goHint(); if (!foc || !recs.has(foc.id)) setFoc(kbStart()); else { kbOn = true; paintMarks(); say(foc); } };
  const onBlur = () => { kbOn = false; ptr = false; paintMarks(); live.textContent = ''; };
  const onPtr = () => { ptr = true; if (kbOn) { kbOn = false; paintMarks(); } };
  svg.addEventListener('keydown', onKbKey); svg.addEventListener('focus', onFocus); svg.addEventListener('blur', onBlur); svg.addEventListener('pointerdown', onPtr, true);

  // ---------- feed ----------
  function rebuild() {
    for (const r of recs.values()) { r.tokEl?.remove(); r.bankEl?.remove(); r.thrEl?.remove(); }
    recs.clear(); landQ.length = 0; cueQ.length = 0; cued.clear(); cueBusy = false; cueOver = 0;
    clearInterval(landTimer); landTimer = 0; for (const t of timers) clearTimeout(t); timers.clear();
    G.fx.innerHTML = '';
    sync(false);
  }
  let lastSync = 0, lastPct = -1, lastFill = -1;
  offs.push(feed.on('reset', rebuild));
  for (const ev of ['device', 'update', 'vuln', 'finding', 'run']) offs.push(feed.on(ev, () => sync(true)));
  offs.push(feed.on('tick', () => {
    const s = feed.state, now = performance.now();
    if (geo && gateFill && s.phase.live) {                // repaint the gate only when the shown value moves (0.5 % steps)
      const gt = geo.gate, p = Math.round(Math.max(0, Math.min(1, s.progress)) * 200) / 200;
      if (p !== lastFill) {
        lastFill = p;
        if (gt.horizontal) gateFill.setAttribute('width', gt.w * p); else { gateFill.setAttribute('y', gt.y + gt.h * (1 - p)); gateFill.setAttribute('height', gt.h * p); }
        const pct = Math.round(p * 100); if (pct !== lastPct && gateText && s.progressKnown !== false) { gateText.textContent = `${pct}%`; lastPct = pct; }
      }
    }
    if (now - lastSync > 250) { lastSync = now; sync(true); }
  }));
  offs.push(feed.on('done', () => sync(true)));
  const ro = new ResizeObserver(() => schedule()); ro.observe(svg);
  const mq = matchMedia('(prefers-reduced-motion: reduce)'); const onMq = () => schedule(); mq.addEventListener?.('change', onMq);
  sync(false); render();

  return {
    destroy() {
      offs.forEach((f) => f()); ro.disconnect(); mq.removeEventListener?.('change', onMq);
      cancelAnimationFrame(raf); cancelAnimationFrame(tipRaf); clearTimeout(thrTimer); clearTimeout(hoverT); clearInterval(landTimer); for (const t of timers) clearTimeout(t);
      svg.removeEventListener('pointermove', onMove); svg.removeEventListener('pointerleave', onLeave); svg.removeEventListener('click', onClick); svg.removeEventListener('wheel', onWheel); svg.removeEventListener('pointerdown', onDown); window.removeEventListener('pointerup', onUp); svg.removeEventListener('dblclick', onDbl); svg.removeEventListener('keydown', onKbKey); svg.removeEventListener('focus', onFocus); svg.removeEventListener('blur', onBlur); svg.removeEventListener('pointerdown', onPtr, true);
      window.removeEventListener('keydown', onKey); hideTip(); root.remove();
    },
    highlight(id) {
      const prev = selected; selected = id || null;
      const p = selected && geo?.tok.get(selected), wasHidden = prev && geo?.tok.get(prev)?.mode === 'hidden';
      if ((p && p.mode === 'hidden') || wasHidden || (prev && !isPinnedId(prev))) { render(); } else paintMarks();
    },
    screenPosition(id) {
      const p = geo?.tok.get(id), b = geo?.bank.get(id);
      const q = p && p.mode !== 'hidden' ? p : b; if (!q) return null;
      const rc = svg.getBoundingClientRect(), k = rc.width / view.w, x = rc.left + (q.x - view.x) * k, y = rc.top + (q.y - view.y) * k;
      return x < rc.left || x > rc.right || y < rc.top || y > rc.bottom ? null : [x, y];
    },
  };
  function isPinnedId(id) { const r = recs.get(id); return r ? r.level === 'critical' : true; }
}

// the frame's line icons (rework/js/icons.js) for bank headers, so banks match the frame's list icons
import { ICON } from '../../icons.js';
const ICONS = ICON;
