// dash/atlas/main.js: Live as a night landscape (design 3, "Atlas"; frame 2-live.png). The contract of every dash version:
//   mount(el, feed, ctx) -> { destroy(), highlight(id|null), screenPosition(id) -> [x, y] | null }
// Data: only `feed` and `ctx.model`. Every light is a device the feed lists, coloured by model.deviceMark; the districts are the
// detected networks (model.networksOf); the share is the feed's own estimate (state.progress), labelled as one. The feed gives
// pages no step share, rate or time left, so none is drawn. It repaints at most once per 250 ms, and only when the feed changes.
const W0 = 1440, H0 = 900;                                   // the scene's own units (the frame's canvas)
const CX = 800, HOR = 330, CAM = 300, FOC = 760, CH = 250, SKY = [930, 150];
const elev = (x, z) => 26 * Math.sin(x / 210) * Math.cos(z / 260) + 14 * Math.sin((x + z) / 330);
const prj = (x, z, y = 0) => { const s = FOC / (z + CAM); return [CX + x * s, HOR + (CH - elev(x, z) - y) * s, s]; };
const STEP_SHORT = { discover: 'Find devices', ports: 'Open ports', versions: 'Services', smb: 'File sharing', web: 'Web pages', tls: 'Encryption',
  ssh: 'Remote sign-in', wazuh: 'Monitoring', vulns: 'Known CVEs', analyse: 'Scoring', analyst: 'Notes', report: 'Report' };
const RECENT_S = 60;                                         // "news in the last minute": found or changed within the last 60 s of the run clock
const MIN_PAINT_MS = 250;                                    // at most 4 repaints a second
const BIG = { 'at-big': 104, 'at-big md': 76, 'at-big sm': 54 };
const LEVEL_WORD = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };

export function mount(el, feed, ctx) {
  const M = ctx.model, tip = ctx.tip, esc = M.esc;
  if (!document.getElementById('atlas-css')) {
    const l = document.createElement('link'); l.id = 'atlas-css'; l.rel = 'stylesheet'; l.href = new URL('./style.css', import.meta.url).href; document.head.appendChild(l);
  }
  const css = getComputedStyle(document.documentElement), tok = (n, f) => css.getPropertyValue(n).trim() || f;
  const COL = { critical: tok('--d3-crit', '#FF4B3E'), high: tok('--d3-high', '#FF8B22'), medium: tok('--d3-med', '#FFC63B'), low: tok('--d3-low', '#7DB4FF'),
    none: tok('--d3-none', '#3BD996'), fragile: tok('--d3-frag', '#B49BFF'), live: tok('--d3-live', '#6FF3E0'), inet: tok('--d3-inet', '#FFC56E'), unknown: '#A3AFBE', wait: '#B6C1E0' };
  const rgba = (hex, a) => { const h = /^#([0-9a-f]{6})$/i.exec(hex) ? hex.slice(1) : 'A3AFBE'; const n = parseInt(h, 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; };

  // ---------- DOM ----------
  el.innerHTML = '';
  const root = document.createElement('div'); root.className = 'at';
  root.innerHTML = `
    <canvas class="at-scene" tabindex="0" role="application" aria-roledescription="network landscape"
      aria-label="Your network as a landscape of light: each light is a device, coloured by its worst level. Arrow keys move between devices, Enter opens a device. The 2D twin shows the same devices top-down."></canvas>
    <div class="at-grain" aria-hidden="true"></div>
    <div class="at-labs" aria-hidden="true"></div>
    <div class="at-empty" hidden></div>
    <section class="at-hud at-step" aria-label="Where the scan is">
      <div class="at-pill"><i></i><span></span></div>
      <h2 class="at-ttl"></h2>
      <div class="at-big"></div>
      <p class="at-sub"></p>
      <p class="at-key"></p>
      <p class="at-stub" hidden></p>
    </section>
    <section class="at-hud at-steps" aria-label="The steps of this scan" hidden><ol></ol></section>
    <section class="at-hud at-twin" aria-label="2D twin"><div class="at-twin-h"><h2>2D twin</h2><span>same devices, top-down</span></div><div class="at-twin-b"></div></section>
    <div class="at-live" role="status" aria-live="polite" aria-atomic="true"></div>`;
  el.appendChild(root);
  const cv = root.querySelector('.at-scene'), labs = root.querySelector('.at-labs'), empty = root.querySelector('.at-empty');
  const hud = { pill: root.querySelector('.at-pill'), pillText: root.querySelector('.at-pill span'), ttl: root.querySelector('.at-ttl'), sub: root.querySelector('.at-sub'),
    key: root.querySelector('.at-key'), stub: root.querySelector('.at-stub'), steps: root.querySelector('.at-steps'), stepList: root.querySelector('.at-steps ol'), twin: root.querySelector('.at-twin-b') };
  const gateText = root.querySelector('.at-big');           // the share (live) or the device count (ended): the one big word
  const live = root.querySelector('.at-live');
  const set = (node, html) => { if (node.dataset.h !== html) { node.innerHTML = html; node.dataset.h = html; } };
  const fmt = (n) => Number(n).toLocaleString('en-IN');

  // ---------- the fit check: the big word takes the largest size that fits its slot ----------
  const mctx = document.createElement('canvas').getContext('2d');
  const measure = (word, c) => { mctx.font = `400 ${BIG[c]}px ${tok('--d3-disp', 'Georgia, serif')}`; return mctx.measureText(word).width; };
  function fitBig(word, ended = false) {
    const room = gateText.clientWidth || 316;
    const wcls = (Object.keys(BIG).find((c) => measure(word, c) <= room) || 'at-big sm') + (ended ? ' ended' : '');
    if (gateText.className !== wcls) gateText.className = wcls;
    if (gateText.textContent !== word) gateText.textContent = word;
  }

  // ---------- the model: districts (detected networks) and one record per device ----------
  let recs = new Map(), dists = [], order = [];
  let selected = null, hovered = null, foc = null, kbOn = false, ptr = false;
  function layout(nets) {
    const ds = nets.map((n, i) => {
      const c = n.devices.length, k = Math.max(26, Math.min(60, 170 / Math.sqrt(c)));
      const rx = Math.min(720, Math.max(200, k * Math.sqrt(c) + 70));
      return { n, i, c, k, rx, rz: rx * 0.5 };
    });
    const DEPTH = [470, 980, 1450], rows = [[]];
    for (const d of ds) {
      const r = rows.length - 1, z = DEPTH[r], room = 1.7 * 720 * (z + CAM) / FOC, used = rows[r].reduce((a, x) => a + 2.16 * x.rx, 0);
      if (rows[r].length && used + 2.16 * d.rx > room && rows.length < DEPTH.length) rows.push([]);
      rows[rows.length - 1].push(d);
    }
    rows.forEach((row, r) => {
      const total = row.reduce((a, x) => a + 2.16 * x.rx, 0); let x = -40 - total / 2;
      for (const d of row) { d.cx = x + 1.08 * d.rx; d.cz = DEPTH[r] + d.rz * (r ? 0.3 : 0.5); x += 2.16 * d.rx; }
    });
    return ds;
  }
  const ipKey = (ip) => String(ip).split('.').reduce((a, b) => a * 256 + (Number(b) || 0), 0);
  function sync() {
    const s = feed.state, nets = M.networksOf(feed.meta, s);
    dists = layout(nets);
    const next = new Map();
    for (const d of dists) {
      const list = d.n.devices.slice().sort((a, b) => (a.found_t - b.found_t) || (ipKey(a.ip) - ipKey(b.ip)));
      list.forEach((v, i) => {
        const r = d.k * Math.sqrt(i + 0.5), a = i * 2.39996 + d.i, mk = M.deviceMark(v), status = M.deviceStatus(v, s);
        next.set(v.id, { id: v.id, v, d, x: d.cx + Math.cos(a) * r, z: d.cz + Math.sin(a) * r * 0.5, level: mk.level, sure: mk.sure, status,
          lit: status !== 'fragile' && (mk.level !== 'none' || status === 'done'), recent: s.phase.live && s.clock - Math.max(v.found_t || 0, v.updated_t || 0) <= RECENT_S,
          inet: M.classOf(v) === 'internet', name: M.nameOf(v), cls: M.classOf(v), cves: v.vulns.length, kev: M.hasKev(v) });
      });
    }
    recs = next;
    order = dists.flatMap((d) => [...recs.values()].filter((r) => r.d === d).map((r) => r.id));
    if (foc && !recs.has(foc)) foc = null;
  }

  // ---------- size: the scene covers the host; HUD cards sit on top ----------
  let W = 0, H = 0, dpr = 1, sc = 1, ox = 0, oy = 0;
  function measureHost() {
    const r = cv.getBoundingClientRect(); W = Math.max(1, Math.round(r.width)); H = Math.max(1, Math.round(r.height)); dpr = Math.min(2, window.devicePixelRatio || 1);
    sc = Math.max(W / W0, H / H0); ox = (W - W0 * sc) / 2; oy = Math.min(0, (H - H0 * sc) / 2);
    if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); bgKey = ''; }
  }
  const toHost = (x, y) => [ox + x * sc, oy + y * sc];

  // ---------- paint: the still scene (sky, ground, pools of light) is cached; the lights are drawn on each repaint ----------
  let bgCan = null, bgKey = '';
  function paintGround(g) {
    const bg = g.createLinearGradient(0, 0, 0, H0); bg.addColorStop(0, '#03050B'); bg.addColorStop(.38, '#071028'); bg.addColorStop(.52, '#0B1736'); bg.addColorStop(1, '#060A18');
    g.fillStyle = bg; g.fillRect(-W0, 0, W0 * 3, H0 * 1.4);
    const sky = g.createRadialGradient(CX, HOR + 40, 40, CX, HOR + 40, 900); sky.addColorStop(0, 'rgba(60,110,190,.32)'); sky.addColorStop(.45, 'rgba(30,50,110,.12)'); sky.addColorStop(1, 'rgba(0,0,0,0)');
    g.fillStyle = sky; g.fillRect(-W0, 0, W0 * 3, H0 * 1.4);
    for (let i = 0; i < 140; i++) { const x = (i * 197.3) % W0, y = (i * 83.7) % (HOR - 20); g.fillStyle = `rgba(220,230,255,${0.12 + (i % 7) * 0.05})`; const p = i % 11 === 0 ? 2 : 1; g.fillRect(x, y, p, p); }
    const au = g.createLinearGradient(0, HOR - 120, 0, HOR + 10); au.addColorStop(0, rgba(COL.live, 0)); au.addColorStop(.7, rgba(COL.live, .08)); au.addColorStop(1, 'rgba(169,155,255,.10)');
    g.fillStyle = au; g.fillRect(-W0, HOR - 120, W0 * 3, 130);
    for (const d of dists) {
      const [sx, sy, s] = prj(d.cx, d.cz), rg = g.createRadialGradient(sx, sy, 0, sx, sy, d.rx * s * 1.25);
      rg.addColorStop(0, rgba(COL.live, .16)); rg.addColorStop(1, rgba(COL.live, 0));
      g.save(); g.translate(sx, sy); g.scale(1, (d.rz / d.rx) * .62); g.translate(-sx, -sy); g.fillStyle = rg; g.beginPath(); g.arc(sx, sy, d.rx * s * 1.25, 0, 7); g.fill(); g.restore();
    }
    for (let z = 1900; z >= -40; z -= 34) for (let x = -1500; x <= 1500; x += 34) {
      const [sx, sy, s] = prj(x, z); if (sx < -10 - ox / sc || sx > W0 + 10 - ox / sc || sy > H0 + 5) continue;
      let lit = 0; for (const d of dists) { const q = ((x - d.cx) / d.rx) ** 2 + ((z - d.cz) / d.rz) ** 2; if (q < 1.25) lit = Math.max(lit, 1 - q / 1.25); }
      const fog = Math.max(0, 1 - z / 2000), a = (0.17 + lit * 0.75) * fog, r = Math.max(.8, 2.1 * s);
      g.fillStyle = lit ? rgba(COL.live, a) : `rgba(140,165,230,${a * .9})`; g.fillRect(sx - r / 2, sy - r / 2, r, r);
    }
  }
  function ground() {
    const key = `${cv.width}x${cv.height}:${sc.toFixed(4)}:${dists.map((d) => `${d.cx | 0},${d.cz | 0},${d.rx | 0}`).join(';')}`;
    if (bgKey === key && bgCan) return bgCan;
    bgCan = bgCan || document.createElement('canvas'); bgCan.width = cv.width; bgCan.height = cv.height;
    const g = bgCan.getContext('2d'); g.setTransform(dpr * sc, 0, 0, dpr * sc, dpr * ox, dpr * oy); paintGround(g); bgKey = key;
    return bgCan;
  }
  function ellipse(g, d, grow = 0) {
    g.beginPath();
    for (let t = 0; t <= 120; t++) { const a = t / 120 * Math.PI * 2, [sx, sy] = prj(d.cx + Math.cos(a) * (d.rx + grow), d.cz + Math.sin(a) * (d.rz + grow * .5)); if (t) g.lineTo(sx, sy); else g.moveTo(sx, sy); }
  }
  function paint() {
    const s = feed.state, isLive = s.phase.live, g = cv.getContext('2d');
    g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, cv.width, cv.height); g.drawImage(ground(), 0, 0);
    g.setTransform(dpr * sc, 0, 0, dpr * sc, dpr * ox, dpr * oy);
    for (const d of dists) {                               // the edge of each network: a glowing ring while the scan runs, a faint line after
      if (isLive) { g.save(); for (let w = 0; w < 3; w++) { ellipse(g, d, w * 10); g.strokeStyle = rgba(COL.live, [.55, .22, .1][w]); g.lineWidth = [2.2, 6, 14][w]; g.shadowColor = COL.live; g.shadowBlur = 24; g.stroke(); } g.restore(); }
      else { ellipse(g, d); g.strokeStyle = rgba(COL.live, .22); g.lineWidth = 1.2; g.stroke(); }
    }
    const list = [...recs.values()].sort((a, b) => b.z - a.z);
    for (const r of list) {
      const [sx, sy, s] = prj(r.x, r.z);
      if (r.status === 'fragile') { g.beginPath(); g.arc(sx, sy, 3.6 * s + 1.5, 0, 7); g.strokeStyle = rgba(COL.fragile, .85); g.lineWidth = 1.2; g.setLineDash([2, 2]); g.stroke(); g.setLineDash([]); }
      else if (!r.lit) {
        if (r.status === 'not-checked') { g.beginPath(); g.arc(sx, sy, 2.8 * s + 1.4, 0, 7); g.strokeStyle = rgba(COL.wait, .7); g.lineWidth = 1.2; g.stroke(); }
        else { g.beginPath(); g.arc(sx, sy, 2.4 * s + 1, 0, 7); g.fillStyle = rgba(COL.wait, .45); g.fill(); }
      } else {
        const c = COL[r.level] || COL.unknown, a = r.sure ? 1 : .55, rad = (r.level === 'none' ? 11 : 16) * s + 6;
        const glow = g.createRadialGradient(sx, sy, 0, sx, sy, rad); glow.addColorStop(0, rgba(c, a)); glow.addColorStop(.25, rgba(c, .66 * a)); glow.addColorStop(1, rgba(c, 0));
        g.fillStyle = glow; g.beginPath(); g.arc(sx, sy, rad, 0, 7); g.fill();
        if (r.level === 'critical' || r.level === 'high') {
          const h = (r.level === 'critical' ? 150 : 80) * s + 10, pg = g.createLinearGradient(0, sy - h, 0, sy); pg.addColorStop(0, rgba(c, 0)); pg.addColorStop(1, rgba(c, .86 * a));
          g.fillStyle = pg; g.fillRect(sx - 1.4, sy - h, 2.8, h);
        }
        g.beginPath(); g.arc(sx, sy, 2.6 * s + 1.2, 0, 7);
        if (r.sure) { g.fillStyle = '#fff'; g.fill(); } else { g.strokeStyle = '#fff'; g.lineWidth = 1.2; g.stroke(); }   // not confirmed: a hollow core, never a solid light
      }
      if (r.recent && r.status !== 'fragile') {
        g.beginPath(); g.arc(sx, sy, 10 * s + 6, 0, 7); g.strokeStyle = rgba(COL.live, .9); g.lineWidth = 1.6; g.stroke();
        const bm = g.createLinearGradient(0, sy - 220 * s, 0, sy); bm.addColorStop(0, rgba(COL.live, 0)); bm.addColorStop(1, rgba(COL.live, .55)); g.fillStyle = bm; g.fillRect(sx - 3, sy - 220 * s, 6, 220 * s);
      }
      if (r.id === selected || r.id === hovered || (kbOn && r.id === foc)) {
        g.save(); g.strokeStyle = '#FFFFFF'; g.lineWidth = 2; g.shadowColor = '#fff'; g.shadowBlur = 12; g.beginPath(); g.arc(sx, sy, 15 * s + 8, 0, 7); g.stroke();
        if (r.id === selected) { g.globalAlpha = .45; g.beginPath(); g.arc(sx, sy, 24 * s + 12, 0, 7); g.stroke(); }
        g.restore();
      }
    }
    const inet = list.filter((r) => r.inet);
    inet.forEach((r, i) => {                               // a path from the internet: only for a device the feed lists as internet-facing
      const [sx, sy] = prj(r.x, r.z), mx = (SKY[0] + sx) / 2 + (i - (inet.length - 1) / 2) * 60, my = Math.min(SKY[1], sy) - 40;
      g.save(); g.globalAlpha = !selected || selected === r.id ? 1 : .4; g.strokeStyle = rgba(COL.inet, .95); g.lineWidth = selected === r.id ? 3.2 : 2; g.shadowColor = COL.inet; g.shadowBlur = 16;
      g.beginPath(); g.moveTo(SKY[0], SKY[1]); g.quadraticCurveTo(mx, my, sx, sy); g.stroke(); g.restore();
    });
    if (inet.length) { g.save(); g.beginPath(); g.arc(SKY[0], SKY[1], 7, 0, 7); g.fillStyle = COL.inet; g.shadowColor = COL.inet; g.shadowBlur = 24; g.fill(); g.restore(); }
    const fg = g.createLinearGradient(0, 640, 0, H0); fg.addColorStop(0, 'rgba(4,6,13,0)'); fg.addColorStop(1, 'rgba(4,6,13,.85)'); g.fillStyle = fg; g.fillRect(-W0, 640, W0 * 3, H0 - 640 + 200);
  }

  // ---------- the words: district labels, the step card, the step strip, the 2D twin ----------
  function labels() {
    const s = feed.state;
    let html = dists.map((d) => {
      const [x, y] = toHost(...prj(d.cx, d.cz - d.rz * .2, 80)), crit = d.n.devices.filter((v) => M.deviceMark(v).level === 'critical').length;
      const name = d.n.cidr ? 'Network' : d.n.label;
      return `<div class="at-lab" style="left:${x.toFixed(1)}px;top:${(y - 30 * sc).toFixed(1)}px"><b>${esc(name)}</b>${d.n.cidr ? `<span class="mono">${esc(d.n.cidr)}</span>` : ''}<div>${fmt(d.c)} ${M.pl(d.c, 'device', 'devices')}${crit ? `, <span class="crit">${fmt(crit)} critical</span>` : ''}</div></div>`;
    }).join('');
    const nInet = [...recs.values()].filter((r) => r.inet).length;
    if (nInet) { const [x, y] = toHost(SKY[0], SKY[1] - 12); html += `<div class="at-lab inet" style="left:${x.toFixed(1)}px;top:${y.toFixed(1)}px"><b>The internet</b><span>reaches ${fmt(nInet)} ${M.pl(nInet, 'device', 'devices')}</span></div>`; }
    set(labs, html);
    const isLive = s.phase.live, ended = !isLive && s.run.state !== 'idle', noDevs = ended && M.totals(s).devices == null;
    empty.hidden = recs.size > 0;
    if (!recs.size) set(empty, `<p>${isLive ? 'Looking for devices. Each one shows here as it answers.' : noDevs ? 'Not checked in this scan' : 'None found'}</p>`);
  }
  function stepCard() {
    const s = feed.state, isLive = s.phase.live, ended = !isLive && s.run.state !== 'idle', rs = s.run.state;
    const t = M.totals(s), n = t.devices;
    const noDevs = ended && M.totals(s).devices == null;    // the run never listed devices: every empty word reads "not checked", never "None"
    const endWord = { done: 'Finished', stopped: 'Stopped', partial: 'Finished, partly', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Not read' }[rs] || 'Ended';
    hud.pill.classList.toggle('on', isLive);
    set(hud.pillText, esc(isLive ? (s.phase.total ? `Live, step ${s.phase.step} of ${s.phase.total}` : 'Live') : ended ? endWord : 'Waiting to start'));
    set(hud.ttl, esc(M.clientPhase(s)));
    gateText.hidden = !isLive && !ended;
    if (isLive) fitBig(s.progressKnown === false ? 'Scanning' : `${Math.round(Math.max(0, Math.min(1, s.progress)) * 100)}%`);
    else if (ended) fitBig(`${n ? fmt(n) : noDevs ? '—' : (ended ? 'None' : '0')}`, true);
    set(hud.sub, esc(isLive ? (s.progressKnown === false ? (s.step ? `${M.capFirst(s.step)}.` : 'The scan is running.') : `of the whole scan, estimated.${s.step ? ` ${M.capFirst(s.step)}.` : ''}`)
      : ended ? (noDevs ? 'Devices: not checked in this scan.' : `${M.pl(n, 'device', 'devices')} found.`) : 'Devices appear here the moment they answer.'));
    // the key: what each mark means, with counts of the devices drawn
    const all = [...recs.values()], nFrag = all.filter((r) => r.status === 'fragile').length, nWait = all.filter((r) => !r.lit && r.status === 'checking').length;
    const nUnchecked = all.filter((r) => !r.lit && r.status === 'not-checked').length, nRecent = all.filter((r) => r.recent && r.status !== 'fragile').length;
    const nClean = all.filter((r) => r.lit && r.level === 'none').length, nNoScore = all.filter((r) => r.lit && r.level === 'unknown').length;
    const nets = M.networksOf(feed.meta, s).filter((n) => n.id !== 'external' && n.id !== 'other').length;   // networks only: the other-addresses and internet-facing buckets are not networks
    const by = { critical: 0, high: 0, medium: 0, low: 0 }; for (const r of all) if (r.lit && by[r.level] != null) by[r.level] += 1;
    const shown = Object.keys(by).filter((l) => by[l]), yet = isLive;
    const levels = noDevs ? 'Not checked in this scan.' : shown.length
      ? `${shown.map((l) => `${fmt(by[l])} ${LEVEL_WORD[l]}`).join(', ')}.${shown.length < 4 ? ` ${yet ? 'None yet at the other levels' : 'None at the other levels'}.` : ''}`
      : (yet ? 'No worst level known yet.' : 'No device has a known vulnerability or finding.');
    const parts = [`<b>Devices found${nets ? ` on ${fmt(nets)} network${nets > 1 ? 's' : ''}` : s.phase.live ? ' · looking' : ''}.</b>${all.length || noDevs ? ` Worst level: ${levels}` : ''}`];
    if (nClean) parts.push(`Green: nothing found (${fmt(nClean)}).`);
    if (nNoScore) parts.push(`Pale blue: a match with no score (${fmt(nNoScore)}).`);
    if (nWait) parts.push(`Grey: found, still being checked (${fmt(nWait)}).`);
    if (nRecent) parts.push(`Aqua rings: news in the last minute (${fmt(nRecent)}).`);
    if (nUnchecked) parts.push(`Grey rings: not checked for known vulnerabilities (${fmt(nUnchecked)}).`);
    if (all.some((r) => r.lit && !r.sure)) parts.push('A hollow centre: not confirmed.');
    if (nFrag) parts.push(`Dashed rings: fragile devices, left alone (${fmt(nFrag)}).`);
    hud.key.hidden = !all.length && !isLive;                  // nothing drawn after the run: the sub line and the scene say why
    set(hud.key, parts.join(' '));
    // an area the run did not check is never headed "none matched"
    const showStub = ended && M.matchingDone(s) && !(t.matches > 0);
    hud.stub.hidden = !showStub;
    if (showStub) set(hud.stub, M.matchingRan(s) ? '<b>No known vulnerabilities matched in this run.</b>' : `<b>Not checked for known vulnerabilities.</b> ${esc(M.capFirst(M.uncheckedWhy(s)))}.`);
  }
  function stepStrip() {
    const s = feed.state, ended = !s.phase.live && s.run.state !== 'idle';
    hud.steps.hidden = !s.stages.length;                     // no stage list (the client view): the step card's sentence says the step
    if (!s.stages.length) return;
    const dur = (a, b) => { const d = Math.max(0, Math.round(b - a)); return `${Math.floor(d / 60)}:${String(d % 60).padStart(2, '0')}`; };
    const html = s.stages.map((st) => {
      const full = st.plain || STEP_SHORT[st.name] || 'A step', short = STEP_SHORT[st.name] || full;
      const word = st.state === 'done' ? (st.started_t != null && st.finished_t != null ? `done in ${dur(st.started_t, st.finished_t)}` : 'done')
        : st.state === 'running' ? (s.step ? s.step.replace(/^this step (is )?/, '') : 'working now') : st.state === 'failed' ? 'could not finish' : st.state === 'skipped' ? 'skipped'
          : st.state === 'stopped' ? 'stopped' : st.state === 'partial' ? 'partly done' : ended ? 'not run' : 'waiting';
      const k = ['done', 'running', 'failed', 'partial'].includes(st.state) ? st.state : 'wait';
      return `<li class="at-st ${k}" title="${esc(`${full}: ${word}`)}"><b>${esc(short)}</b><i></i><span>${esc(word)}</span></li>`;
    }).join('');
    hud.stepList.style.setProperty('--n', String(s.stages.length));
    set(hud.stepList, html);
  }
  function twin() {
    if (!recs.size) {
      const s = feed.state, ended = !s.phase.live && s.run.state !== 'idle';
      set(hud.twin, `<p class="at-twin-none">${!ended ? 'No devices to show yet.' : M.totals(s).devices == null ? 'Devices: not checked in this scan.' : 'No devices found.'}</p>`);
      return;
    }
    const x0 = Math.min(...dists.map((d) => d.cx - d.rx)), x1 = Math.max(...dists.map((d) => d.cx + d.rx));
    const z0 = Math.min(...dists.map((d) => d.cz - d.rz)), z1 = Math.max(...dists.map((d) => d.cz + d.rz));
    const k = Math.min(240 / (x1 - x0), 124 / (z1 - z0)), dx = (268 - (x1 - x0) * k) / 2, dz = 14 + (130 - (z1 - z0) * k) / 2;
    const X = (x) => (dx + (x - x0) * k).toFixed(1), Y = (z) => (dz + (z - z0) * k).toFixed(1), isLive = feed.state.phase.live;
    const rings = dists.map((d) => `<ellipse cx="${X(d.cx)}" cy="${Y(d.cz)}" rx="${(d.rx * k).toFixed(1)}" ry="${(d.rz * k).toFixed(1)}" fill="none" stroke="${isLive ? 'var(--d3-live)' : 'var(--rule)'}" stroke-width="${isLive ? 1.5 : 1}"/>`).join('');
    const dots = [...recs.values()].map((r) => {
      const cx = X(r.x), cy = Y(r.z);
      let m = r.status === 'fragile' ? `<circle cx="${cx}" cy="${cy}" r="2" fill="none" stroke="${COL.fragile}" stroke-width=".9" stroke-dasharray="1.4 1.2"/>`
        : !r.lit ? (r.status === 'not-checked' ? `<circle cx="${cx}" cy="${cy}" r="2" fill="none" stroke="${COL.wait}" stroke-width=".9"/>` : `<circle cx="${cx}" cy="${cy}" r="1.7" fill="#6B7598"/>`)
          : r.sure ? `<circle cx="${cx}" cy="${cy}" r="2.1" fill="${COL[r.level] || COL.unknown}"/>` : `<circle cx="${cx}" cy="${cy}" r="1.9" fill="none" stroke="${COL[r.level] || COL.unknown}" stroke-width="1"/>`;
      if (r.recent && r.status !== 'fragile') m += `<circle cx="${cx}" cy="${cy}" r="4.2" fill="none" stroke="var(--d3-live)" stroke-width="1"/>`;
      if (r.id === selected) m += `<circle cx="${cx}" cy="${cy}" r="5.5" fill="none" stroke="var(--ink)" stroke-width="1.5"/>`;
      return m;
    }).join('');
    const inet = [...recs.values()].filter((r) => r.inet);
    const arcs = inet.length ? inet.map((r) => `<line x1="258" y1="4" x2="${X(r.x)}" y2="${Y(r.z)}" stroke="var(--d3-inet)" stroke-width="${r.id === selected ? 1.6 : .9}" stroke-dasharray="3 2"/>`).join('') + '<circle cx="258" cy="4" r="3" fill="var(--d3-inet)"/>' : '';
    set(hud.twin, `<svg viewBox="0 0 268 150" role="img" aria-label="Top-down view of the same ${fmt(recs.size)} ${M.pl(recs.size, 'device', 'devices')}">${arcs}${rings}${dots}</svg>`);
  }

  // ---------- one repaint, at most every 250 ms ----------
  let lastPaint = 0, pending = 0, raf = 0;
  function render() { pending = 0; raf = 0; lastPaint = performance.now(); measureHost(); sync(); paint(); labels(); stepCard(); stepStrip(); twin(); }
  function schedule() {
    if (pending || raf) return;
    const wait = Math.max(0, MIN_PAINT_MS - (performance.now() - lastPaint));
    pending = setTimeout(() => { pending = 0; raf = requestAnimationFrame(render); }, wait);
  }
  const repaintMarks = () => { if (!raf && !pending) raf = requestAnimationFrame(() => { raf = 0; paint(); }); };

  // ---------- pointer: the nearest light within reach opens; a tooltip on hover ----------
  function hostPos(r) { const [x, y] = prj(r.x, r.z); return toHost(x, y); }
  function nearest(clientX, clientY) {
    const rc = cv.getBoundingClientRect(), px = clientX - rc.left, py = clientY - rc.top;
    let best = null, bd = 16;
    for (const r of recs.values()) { const [x, y] = hostPos(r), d = Math.hypot(px - x, py - y); if (d < bd) { bd = d; best = r.id; } }
    return best;
  }
  const levelText = (r) => (r.status === 'fragile' ? 'Left alone on purpose' : !r.lit ? (r.status === 'not-checked' ? 'Not checked for known vulnerabilities' : 'Still being checked')
    : r.level === 'none' ? 'Nothing found' : `${M.LEVEL_LABEL[r.level]}${r.sure ? '' : ', not confirmed'}`);
  function showTip(id, cx, cy) {
    const r = recs.get(id); if (!r) return hideTip();
    const cls = M.CLASSES.find((c) => c.id === r.cls);
    tip.innerHTML = `<b>${esc(r.name)}</b><div class="mono">${esc(r.v.ip)}</div>
      <div class="r"><span>Type</span><span>${esc(cls ? cls.one : 'Device')}</span></div>
      <div class="r"><span>Worst</span><span>${esc(levelText(r))}</span></div>
      ${r.status === 'not-checked' ? '<div class="r"><span>Known vulnerabilities</span><span>not checked</span></div>' : r.lit && r.status !== 'fragile' ? `<div class="r"><span>Known vulnerabilities</span><span class="mono">${fmt(r.cves)}</span></div>` : ''}
      ${r.kev ? '<div class="r"><span>Known exploited</span><span>Yes (CISA KEV)</span></div>' : ''}`;
    tip.style.left = `${Math.min(cx + window.scrollX + 14, window.scrollX + innerWidth - 300)}px`;
    tip.style.top = `${cy + window.scrollY + 14}px`;
    tip.classList.add('on');
  }
  function hideTip() { if (tip.classList.contains('on')) tip.classList.remove('on'); }
  let hoverT = 0;
  const onMove = (e) => {
    const id = nearest(e.clientX, e.clientY);
    cv.style.cursor = id ? 'pointer' : 'default';
    clearTimeout(hoverT);
    if (id) { const cx = e.clientX, cy = e.clientY; hoverT = setTimeout(() => { if (id !== hovered) { hovered = id; repaintMarks(); } showTip(id, cx, cy); }, 90); }
    else { if (hovered) { hovered = null; repaintMarks(); } hideTip(); }
  };
  const onLeave = () => { clearTimeout(hoverT); if (hovered) { hovered = null; repaintMarks(); } hideTip(); };
  const onClick = (e) => { const id = nearest(e.clientX, e.clientY); if (id) { clearTimeout(hoverT); hideTip(); ctx.openDevice(id); } };
  cv.addEventListener('pointermove', onMove); cv.addEventListener('pointerleave', onLeave); cv.addEventListener('click', onClick);

  // ---------- keyboard: Tab reaches the scene; Left/Right move inside a network, Up/Down to the next network; Enter opens ----------
  function say(id) {
    const r = recs.get(id); if (!r) { live.textContent = ''; return; }
    const ids = order.filter((x) => recs.get(x).d === r.d);
    live.textContent = `${r.name}, ${levelText(r).toLowerCase()}. ${r.d.n.cidr ? `Network ${r.d.n.cidr}` : r.d.n.label}, ${ids.indexOf(id) + 1} of ${ids.length}. Press Enter to open.`;
  }
  function move(key) {
    if (!foc || !recs.has(foc)) return order[0] || null;
    const r = recs.get(foc), ids = order.filter((x) => recs.get(x).d === r.d), i = ids.indexOf(foc);
    if (key === 'ArrowRight' || key === 'ArrowLeft') return ids[Math.max(0, Math.min(ids.length - 1, i + (key === 'ArrowRight' ? 1 : -1)))];
    const di = dists.indexOf(r.d) + (key === 'ArrowDown' ? 1 : -1); if (di < 0 || di >= dists.length) return foc;
    const nx = order.filter((x) => recs.get(x).d === dists[di]); return nx[Math.min(i, nx.length - 1)] || foc;
  }
  const onKey = (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key.startsWith('Arrow')) { e.preventDefault(); hideTip(); foc = move(e.key); kbOn = Boolean(foc); repaintMarks(); say(foc); }
    else if ((e.key === 'Enter' || e.key === ' ') && foc) { e.preventDefault(); hideTip(); ctx.openDevice(foc); }
    else if (e.key === 'Escape') { foc = null; kbOn = false; repaintMarks(); live.textContent = ''; }
  };
  const onFocus = () => { if (ptr) return; foc = foc && recs.has(foc) ? foc : (selected && recs.has(selected) ? selected : order[0] || null); kbOn = Boolean(foc); repaintMarks(); if (foc) say(foc); };
  const onBlur = () => { kbOn = false; ptr = false; repaintMarks(); live.textContent = ''; };
  const onPtr = () => { ptr = true; if (kbOn) { kbOn = false; repaintMarks(); } };
  cv.addEventListener('keydown', onKey); cv.addEventListener('focus', onFocus); cv.addEventListener('blur', onBlur); cv.addEventListener('pointerdown', onPtr, true);

  // ---------- feed ----------
  const offs = [];
  offs.push(feed.on('reset', schedule));
  for (const ev of ['device', 'update', 'vuln', 'finding', 'run', 'stage', 'done']) offs.push(feed.on(ev, schedule));
  offs.push(feed.on('tick', () => {
    const s = feed.state;
    if (gateText && s.progressKnown !== false && s.phase.live) { const w = `${Math.round(Math.max(0, Math.min(1, s.progress)) * 100)}%`; if (gateText.textContent !== w) fitBig(w); }
    schedule();
  }));
  const ro = new ResizeObserver(() => schedule()); ro.observe(root);
  document.fonts?.ready?.then(() => { if (root.isConnected) schedule(); });
  render();

  return {
    destroy() {
      offs.forEach((f) => f()); ro.disconnect(); clearTimeout(pending); cancelAnimationFrame(raf); clearTimeout(hoverT);
      cv.removeEventListener('pointermove', onMove); cv.removeEventListener('pointerleave', onLeave); cv.removeEventListener('click', onClick);
      cv.removeEventListener('keydown', onKey); cv.removeEventListener('focus', onFocus); cv.removeEventListener('blur', onBlur); cv.removeEventListener('pointerdown', onPtr, true);
      hideTip(); root.remove();
    },
    highlight(id) { selected = id || null; repaintMarks(); twin(); },
    screenPosition(id) {
      const r = recs.get(id); if (!r) return null;
      const rc = cv.getBoundingClientRect(), [x, y] = hostPos(r), px = rc.left + x, py = rc.top + y;
      return px < rc.left || px > rc.right || py < rc.top || py > rc.bottom ? null : [px, py];
    },
  };
}
