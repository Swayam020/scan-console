// dash/atlas/scene.js: the Atlas night landscape (design 3), shared by Live (dash/atlas/main.js, frame 2-live.png) and the Network
// map (pages/map.js, frame 3-network-map.png). Every light is a device the feed lists, on its district, coloured by
// model.deviceMark: a hollow centre when not confirmed, grey while being checked, a grey ring when the vulnerability check did not
// run, a dashed ring for a fragile device; aqua rings for news in the last minute of a live run; gold paths only for devices the
// feed lists as internet-facing. Data: only `feed` and `ctx.model`. The page owns its cards; the scene repaints at most once per
// 250 ms, and only when the feed changes.
//   createScene(root, feed, ctx, opt) -> { render, schedule, repaintMarks, recs(), dists(), select(id), selected(), twinSVG(),
//                                           levelText(rec), hostPos(rec), screenPosition(id), COL, destroy() }
//   opt.districts()   [{ id, cidr, name?, label, devices }]: Live passes the detected networks, the map their class districts
//   opt.tall          the map: each light stands on a pole, a taller light is a worse problem; Live: a pillar over critical and high
//   opt.minR          the smallest district radius in scene units (200; the map's class districts are often small, so 130)
//   opt.shift         moves the districts and the internet sideways, in scene units (the map: left, clear of its legend card)
//   opt.pick(id)      a click or Enter on a light (Live opens the device, the map selects it)
//   opt.enterWord     the end of the spoken line for a light ("Press Enter to open.")
//   opt.dim(rec)      true: the light is drawn faint (the map's search and filters)
//   opt.tags()        ids whose name is written beside the light (the map)
//   opt.twin          the element the 2D twin is drawn in
//   opt.after()       the page's own words, after each repaint
//   opt.low           with opt.floor: the picture is centred between opt.ceil() (host px, the page head) and the floor (Internet-facing,
//                     the map: UI tonight items 6 and 7)
//   opt.fill          a share (0-1): a row narrower than its room between the cards grows to fill that share, at most twice its size
//   opt.camera        Live (UI polish item 3): the view can be turned (drag), zoomed (wheel, pinch, + and -) and moved (shift-drag);
//                     its home is the frame's own view, drawn with the same projection, so nothing moves until the user asks
//   opt.viewChanged(n) the named view the camera is at ('overview' | 'low' | 'top' | null), after each camera change
//   opt.wheelHint()   a plain wheel over the scene: it scrolls the page (never trapped); Live says Ctrl or Cmd + the wheel zooms
//   opt.hoods         Live (UI polish item 3, A Neighbourhoods, Swayam's pick 28 Nov): a network is a wide ground with one pool per
//                     device type round its middle, each named with its count; while a stage runs a soft beam turns round the middle
//                     and a ripple rolls out when a step finishes (opt.alive's gating). The map and Internet-facing pass none
//   opt.nested        frame C without the camera (the Scan page's glimpse): with opt.plane, the nested rings and the soft marks, no camera hands
//   opt.horizon       frame C, Live and the map: () => host px; the horizon sits no lower than that (more ground for the rings)
//   opt.plane         the Atlas target Swayam approved (26-27 Nov, again 29 Nov 17:38; frames 3-network-map.png, 2-live.png): one wide
//                     horizon plane across the host; each group a zone along it (a column, sized by its device count, its name above it);
//                     each light on the ground with a beam over it, taller = worse; "The internet" always at the top (no line until the
//                     feed lists an internet-facing device); Live: one aqua ring on the plane, its size = how far the step is (the feed's
//                     own count, else the scan's estimate), eased; the lights drift a little while a stage runs. Map and Live
//   opt.alive()       Live: true while a stage is running and nothing holds the scan (no Stop out, the slot read); the district rings
//                     breathe and a pulse crosses each district. Paint only (no data), at most 24 frames a second, never while the
//                     tab is hidden, never with reduced motion. Data repaints stay at most 4 a second (MIN_PAINT_MS)
export const W0 = 1440, H0 = 900;                            // the scene's own units (the frames' canvas)
const CX = 800, HOR0 = 330, CAM = 300, FOC = 760, CH0 = 250, SKY = [930, 150];
const HZ = 0.9;                                              // A Neighbourhoods: the plain's depth to its width (a disc is 0.5)
const hills = (x, z) => 26 * Math.sin(x / 210) * Math.cos(z / 260) + 14 * Math.sin((x + z) / 330);
const RECENT_S = 60;                                         // "news in the last minute": found or changed within the last 60 s of the run clock
const MIN_PAINT_MS = 250;                                    // at most 4 repaints a second
const NEAR = 40;                                              // nearer than NEAR the camera draws nothing
// feat/ui-live3 (Swayam 29 Nov: "it is very jittery"): frames on every display refresh, so motion never alternates 2 and 3 refreshes a
// frame (24 a second on a 60 Hz screen did); a machine whose paint takes over SLOW_MS on average gets an even 30 a second (every
// second refresh), back to every refresh under FAST_MS. EASE_MS: a device moving to a new place glides; DROP_MS: a new one drops in
const SLOW_MS = 9, FAST_MS = 6, HALF_MS = 1000 / 30, EASE_MS = 700, FIELD_EASE_MS = 1100, CALM_MS = 100, DROP_MS = 650, FADE_MS = 450;
// FIELD_EASE_MS (feat/ui-live-polish item 2, Live only; review SHOULD 1: the map keeps 700): a zone growing or a device moving to its type's zone glides slowly enough to follow
const ease = (p) => 1 - (1 - Math.min(1, Math.max(0, p))) ** 3;   // ease-out cubic
// Live's home (A Neighbourhoods, pen ruling 28 Nov, toward frame A that Swayam picked): looking down a little more than the frame's
// own view, so a pool's lights read apart; the map and Internet-facing keep the frame's view (no camera: prj0 exactly)
const FIELD_LIFT = 700, FIT_K = 4;   // build 10: see HG; FIT_K: how far out a framed view may sit
const HOME_TILT = 0.27, FIT_WORK = 600;                 // FIT_WORK: the most plains one fit may score, calls x networks (review MUST-1: 16 networks took up to
// 1 s): one network needs at most 63 calls, up to three networks at most 189 each, so they finish; 16 networks get 37 calls). Counted, never timed: an 8 ms clock gave a slow or busy machine a different picture of the same scan (full size over the
// cards, or the smallest size with a pool's name left out; ui-1's walk 29 Nov), so the same scan now draws the same everywhere
const TILT = [-0.08, 1.35], ZOOM = [0.35, 1.8], PAN = 900;   // the camera's reach: from a little under the frame's angle to nearly top-down
const VIEWS = { overview: { yaw: 0, tilt: 0, k: 1 }, low: { yaw: 0.42, tilt: -0.06, k: 0.85 }, top: { yaw: 0, tilt: 1.32, k: 1.05 } };
const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
// the camera, pure (build 10: the scene and the tests use the same). K = { CH: the eye's height, HG: the ground's horizon (see HG) }
export function camBasis(c, pv, K) {                         // the eye for camera c, turned round the pivot pv (the districts' middle)
  const ca = Math.cos(c.tilt), sa = Math.sin(c.tilt), cy = Math.cos(c.yaw), sy = Math.sin(c.yaw);
  const rot = ([x, y, z]) => { const y1 = y * ca - z * sa, z1 = y * sa + z * ca; return [x * cy + z1 * sy, y1, -x * sy + z1 * cy]; };   // tilt, then turn
  const O = rot([-pv[0], K.CH, -CAM - pv[1]]);                // the frame's eye, seen from the pivot, turned
  return { e: [pv[0] + c.px + c.k * O[0], c.k * O[1], pv[1] + c.pz + c.k * O[2]], r: rot([1, 0, 0]), u: rot([0, 1, 0]), f: rot([0, 0, 1]),
    hz: Math.max(-1600, K.HG - FOC * Math.tan(c.tilt)) };    // hz: where the horizon now sits
}
export function camFlat(B, x, z, K) {                        // a point on the flat ground through the eye B (frame px), null nearer than NEAR
  const dx = x - B.e[0], dy = -B.e[1], dz = z - B.e[2], zc = dx * B.f[0] + dy * B.f[1] + dz * B.f[2];
  if (zc < NEAR) return null;
  const s = FOC / zc;
  return [CX + (dx * B.r[0] + dy * B.r[1] + dz * B.r[2]) * s, K.HG - (dx * B.u[0] + dy * B.u[1] + dz * B.u[2]) * s];
}
export const hostToGround = (xh, yh, K, G) => { const s = Math.max(.05, ((yh - G.oy) / G.sc - K.HG) / K.CH); return [((xh - G.ox) / G.sc - CX) / s, FOC / s - CAM]; };
export function polysBox(polys, c, pv, K, G) {               // the shapes' box in host px through camera c (null: part behind the eye)
  const B = camBasis(c, pv, K); let l = 1e9, r = -1e9, t = 1e9, b = -1e9;
  for (const poly of polys) for (const [x, z] of poly) { const p = camFlat(B, x, z, K); if (!p) return null; const hx = G.ox + p[0] * G.sc, hy = G.oy + p[1] * G.sc; l = Math.min(l, hx); r = Math.max(r, hx); t = Math.min(t, hy); b = Math.max(b, hy); }
  return { l, r, t, b };
}
// build 10 (Swayam 23:54 "top down doesnt cover it properly"): a turned view (yaw, tilt, k of v) framed so the shapes (the network
// rings, ground) fill the free rect F (host px) at most, centred in it: k sets the size, px/pz the place (Newton steps on the box's middle)
export function fitCam(polys, v, pv, F, K, G) {
  const c = { yaw: v.yaw, tilt: v.tilt, k: v.k, px: 0, pz: 0 }, at = (q) => polysBox(polys, q, pv, K, G);
  const fw = (F.r - F.l) * .96, fh = (F.b - F.t) * .96, fx = (F.l + F.r) / 2, fy = (F.t + F.b) / 2, mid = (bx) => [(bx.l + bx.r) / 2, (bx.t + bx.b) / 2];
  for (let it = 0; it < 12; it++) {
    let bx = at(c); if (!bx) { c.k = Math.min(FIT_K, c.k * 1.3); continue; }
    const f = Math.max((bx.r - bx.l) / fw, (bx.b - bx.t) / fh); c.k = clamp(c.k * (f > 1 ? Math.min(f, 2) : Math.max(f, .6) ** .9), ZOOM[0], FIT_K);
    bx = at(c); if (!bx) continue;
    const [mx, my] = mid(bx), e = 20, ax = at({ ...c, px: c.px + e }), az = at({ ...c, pz: c.pz + e });
    if (!ax || !az) continue;
    const [ax0, ay0] = mid(ax), [az0, ay1] = mid(az), j11 = (ax0 - mx) / e, j21 = (ay0 - my) / e, j12 = (az0 - mx) / e, j22 = (ay1 - my) / e, det = j11 * j22 - j12 * j21;
    if (Math.abs(det) < 1e-9) continue;
    const dx = fx - mx, dy = fy - my; c.px += (j22 * dx - j12 * dy) / det; c.pz += (-j21 * dx + j11 * dy) / det;
    const far = Math.hypot(c.px, c.pz); if (far > PAN) { c.px *= PAN / far; c.pz *= PAN / far; }
  }
  return c;
}
const BEAM = { critical: 170, high: 118, medium: 80, low: 50, unknown: 50, none: 0 };   // opt.plane: the beam over a light, worst tallest
const LIFT = { critical: 150, high: 104, medium: 70, low: 44, unknown: 44, none: 22 };   // the map: the height of a light, worst tallest

const ipKey = (ip) => String(ip).split('.').reduce((a, b) => a * 256 + (Number(b) || 0), 0);
const byFound = (a, b) => (a.found_t - b.found_t) || (ipKey(a.ip) - ipKey(b.ip));
// opt.hoods: one pool per device type (the product's own classes, in their order) on a ring round the network's middle. Every device
// is in exactly one pool (a type not in the list goes to 'unknown'); sizes are in units of the light spacing (a pool of n lights is
// about sqrt(n) across); u, w: the pool's middle; R: the ground's radius. Pure, so a node test runs it (final read SHOULD 2)
export function hoodsOf(devices, classes, classOf) {
  const by = new Map(classes.map((c) => [c.id, []]));
  for (const v of devices) (by.get(classOf(v)) || by.get('unknown')).push(v);
  const gs = classes.map((c) => ({ id: c.id, label: c.label, list: by.get(c.id).sort(byFound) })).filter((g) => g.list.length);
  // a big pool spreads out, a small one stays compact (pen 28 Nov, after build-2's 51 tight servers): the gap between lights
  // grows with the square root of the count, from 1 (8 devices or fewer) to 1.8 (26 or more)
  gs.forEach((g) => { g.sp = Math.min(1.8, Math.max(1, Math.sqrt(g.list.length / 8))); g.r = g.sp * Math.sqrt(g.list.length) + 0.9; });
  if (gs.length < 2) { gs.forEach((g) => { g.u = 0; g.w = 0; }); return { gs, R: (gs[0]?.r || 1) + 1.2 }; }
  const span = gs.map((g) => 2 * g.r + 1.6), circ = span.reduce((a, b) => a + b, 0), big = Math.max(...gs.map((g) => g.r));
  const ring = Math.max(circ / (2 * Math.PI), big * 0.75 + 1.2);   // the biggest pool comes near the middle, never over it
  let a = Math.PI / 2;                                       // the first type at the back, the rest round in the classes' order
  gs.forEach((g, j) => { const da = span[j] / circ * Math.PI * 2; a += da / 2; g.u = Math.cos(a) * ring; g.w = Math.sin(a) * ring; a += da / 2; });
  // the ground is centred on the pools as placed and just holds them (a big pool on one side no longer leaves the other side empty)
  const cu = (Math.min(...gs.map((g) => g.u - g.r)) + Math.max(...gs.map((g) => g.u + g.r))) / 2, cw = (Math.min(...gs.map((g) => g.w - g.r)) + Math.max(...gs.map((g) => g.w + g.r))) / 2;
  gs.forEach((g) => { g.u -= cu; g.w -= cw; });
  return { gs, R: Math.max(...gs.map((g) => Math.hypot(g.u, g.w) + g.r)) + 1.2 };
}

// Live's home fit (clearAtHome below): the largest size F[i] at which some placement scores no c (cards, boxes, the host's edge),
// with the fewest l (names on another plain) at that size. Smaller is clear more often, so after the full size the sizes are
// halved down (about 4 looked at, not all). score(at) -> [c, l] for at = [f, e, dx]. It stops after budget calls (a count, never
// a clock, so every machine picks the same) and keeps the best seen so far, so a big site never holds the page; it always
// returns a placement.
export function fitSearch(F, E, DX, score, budget = Infinity) {
  let best = null, calls = 0, over = false;                 // best: [c, l, at], the least touching seen
  function tryAt(f, all) {                                   // the best clear placement at size f (all: look at every one), or null
    let pick = null;
    for (const e of E) for (const dx of DX) {
      if (best && calls >= budget) { over = true; return pick; }
      const at = [f, e, dx], [c, l] = score(at); calls += 1;
      if (!best || c < best[0] || (c === best[0] && l < best[1])) best = [c, l, at];
      if (!c && (!pick || l < pick[0])) { pick = [l, at]; if (!l || !all) return pick; }
    }
    return pick;
  }
  let pick = tryAt(F[0], true);
  if (!pick && !over) {
    let lo = 1, hit = -1, found = tryAt(F[F.length - 1], false);
    if (found) hit = F.length - 1;
    while (!over && hit > 0 && lo < hit) { const m = (lo + hit) >> 1, p = tryAt(F[m], false); if (p) { hit = m; found = p; } else lo = m + 1; }
    pick = hit > 0 && !over ? tryAt(F[hit], true) || found : found;
  }
  return { at: pick ? pick[1] : best[2], calls, over };
}

export function createScene(root, feed, ctx, opt) {
  const M = ctx.model, tip = ctx.tip, esc = M.esc;
  const FIELD = Boolean(opt.plane && (opt.camera || opt.nested));   // Live, the map (camera) and a still glimpse (opt.nested, no camera): the nested rings, the soft marks
  const css = getComputedStyle(document.documentElement), tok = (n, f) => css.getPropertyValue(n).trim() || f;
  const COL = { critical: tok('--d3-crit', '#FF4B3E'), high: tok('--d3-high', '#FF8B22'), medium: tok('--d3-med', '#FFC63B'), low: tok('--d3-low', '#7DB4FF'),
    none: tok('--d3-none', '#3BD996'), fragile: tok('--d3-frag', '#B49BFF'), live: tok('--d3-live', '#6FF3E0'), inet: tok('--d3-inet', '#FFC56E'), unknown: tok('--d3-unknown', '#B3ACA2'), wait: tok('--d3-wait', '#B6C1E0'), waitDim: tok('--d3-wait-dim', '#6B7598'), possible: tok('--steel', '#B4BFCC') };
  const lc = (r) => (r.level === 'none' && r.v?.possible?.length ? COL.possible : COL[r.level] || COL.unknown);   // b9 S5 (pen 29 Nov): possible-only in steel, the map legend's colour, never the 'none' green
  const rgba = (hex, a) => { const h = /^#([0-9a-f]{6})$/i.exec(hex) ? hex.slice(1) : 'A3AFBE'; const n = parseInt(h, 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; };
  const cv = root.querySelector('.at-scene'), labs = root.querySelector('.at-labs'), live = root.querySelector('.at-live');
  const set = (node, html) => { if (node.dataset.h !== html) { node.innerHTML = html; node.dataset.h = html; } };
  const fmt = (n) => Number(n).toLocaleString('en-IN');
  const dim = (r) => Boolean(opt.dim?.(r));
  let sky = [SKY[0] + (opt.shift || 0) * 0.9, SKY[1]];   // opt.plane: set by the layout, between the top cards   // "The internet", moved with the districts
  // the camera: Live keeps the frame's; the map (opt.view) looks down more steeply, so its rows of districts sit apart on screen
  const elev = opt.hoods || opt.plane ? () => 0 : hills;                  // A Neighbourhoods: a flat plain, as its frame (the map and Internet-facing keep their hills)
  const HOR = opt.view?.hor ?? HOR0, CH = opt.view?.ch ?? CH0, DEPTH = opt.view?.depth || [470, 980, 1450];
  // build 10 (Swayam 23:54 "top down doesnt cover it properly"): the nested field maps host px to the ground through a horizon FIELD_LIFT
  // above the painted one, so the network ring just under the sky is a ground shape a turned eye can frame (through the painted horizon
  // its far side ran out ~100x deeper than its near side); home shows the same picture, as both ways use HG
  const HG = FIELD ? HOR - FIELD_LIFT : HOR;
  // the marks' size (the third value) is s x MK: on the field MK keeps them the size they had through the painted horizon (layoutNet sets it)
  let MK = 1;
  const prj0 = (x, z, y = 0) => { const s = FOC / (z + CAM); return [CX + x * s, HG + (CH - elev(x, z) - y) * s, s * MK]; };   // the frame's view
  // the camera (opt.camera): V is its basis while it is off the frame's view (null there: prj0, exactly; atHome() means the frame's
  // view, which is home for every page but Live, whose home is HOME_TILT). A point nearer than NEAR, or behind it, projects to NaN
  // with s = 0 and is not drawn. The layout never follows the camera: it uses prj0, and Live's fit a fixed home eye (basis(home)),
  // never cam, so turning the view never moves a device in the landscape, only the eye
  // Live's home is HOME_TILT (the Overview and Reset buttons go back to it); every other page's home is the frame's view
  const homeT = opt.camera && opt.hoods ? HOME_TILT : 0, VW = { ...VIEWS, overview: { ...VIEWS.overview, tilt: homeT } };
  const cam = { yaw: 0, tilt: homeT, k: 1, px: 0, pz: 0 };
  let V = null, piv = [0, 600];
  const atHome = () => cam.yaw === 0 && cam.tilt === 0 && cam.k === 1 && cam.px === 0 && cam.pz === 0;
  const CAMK = { CH, HG };   // build 10: the camera's numbers for the pure camBasis / fitCam (the tests use the same)
  const basis = (c, pv) => camBasis(c, pv, CAMK);
  function aim() {
    if (!opt.camera || atHome()) { V = null; return; }
    V = basis(cam, piv);
  }
  const prjV = (B, x, z, y = 0) => {
    const dx = x - B.e[0], dy = elev(x, z) + y - B.e[1], dz = z - B.e[2], zc = dx * B.f[0] + dy * B.f[1] + dz * B.f[2];
    if (zc < NEAR) return [NaN, NaN, 0];
    const s = FOC / zc;
    return [CX + (dx * B.r[0] + dy * B.r[1] + dz * B.r[2]) * s, HG - (dx * B.u[0] + dy * B.u[1] + dz * B.u[2]) * s, s * MK];
  };
  const prj = (x, z, y = 0) => {
    if (!V) return prj0(x, z, y);
    return prjV(V, x, z, y);
  };
  const pivOf = (ds) => [(Math.min(...ds.map((d) => d.cx - d.rx)) + Math.max(...ds.map((d) => d.cx + d.rx))) / 2, ds.reduce((a, d) => a + d.cz, 0) / ds.length];

  // ---------- the model: districts and one record per device ----------
  let recs = new Map(), dists = [], order = [], labTop = null;   // labTop: the highest name's top at the last paint, from the scene's top (the map's fit)
  let selected = null, hovered = null, foc = null, kbOn = false, ptr = false;
  function layout(nets) {
    if (opt.plane) return FIELD ? layoutNet(nets) : layoutPlane(nets);
    const ds = nets.map((n, i) => {
      const c = n.devices.length, k = Math.max(26, Math.min(60, 170 / Math.sqrt(c)));
      if (opt.hoods) { const h = hoodsOf(n.devices, M.CLASSES, M.classOf), kh = Math.max(34, k), rx = Math.min(900, Math.max(opt.minR || 200, kh * h.R)); return { n, i, c, k: kh, rx, rz: rx * HZ, h }; }   // a round plain: deep enough to tell the pools apart
      const rx = Math.min(720, Math.max(opt.minR || 200, k * Math.sqrt(c) + 70));
      return { n, i, c, k, rx, rz: rx * 0.5 };
    });
    // rows: nearest first, each as wide as its depth allows; when the rows cannot hold every district, every district is drawn
    // smaller (down to 40 %) until they do, so no light is pushed off the scene (T07 review SHOULD-5: 16 networks x 30 devices)
    const pack = (g) => {
      const rows = [[]];
      for (const d of ds) {
        const r = rows.length - 1, room = 1.7 * 720 * (DEPTH[r] + CAM) / FOC, used = rows[r].reduce((a, x) => a + 2.16 * x.rx * g, 0);
        if (rows[r].length && used + 2.16 * d.rx * g > room) { if (rows.length === DEPTH.length) return null; rows.push([]); }
        rows[rows.length - 1].push(d);
      }
      return rows;
    };
    let g = 1, rows = pack(1);
    while (!rows && g > 0.45) { g -= 0.1; rows = pack(g); }
    if (!rows) { rows = DEPTH.map(() => []); ds.forEach((d, i) => rows[Math.min(DEPTH.length - 1, Math.floor(i * DEPTH.length / ds.length))].push(d)); }
    const grow = (d, f) => { d.rx *= f; d.rz *= f; d.k *= f; };
    if (g < 1) ds.forEach((d) => grow(d, g));
    // each row stays inside the host (24 px in) and out of the cards: opt.keep() lists card boxes on the host ({ l, r, b });
    // a row whose lights could reach above a card's foot keeps to the side of it; a row that is still too wide is drawn smaller
    const keep = opt.keep?.() || [], X = (h, sz) => ((h - ox) / sc - CX) / sz;
    let far = -Infinity;                                       // opt.hoods: the far edge of the rows so far (a plain is deep)
    rows.forEach((row, r) => {
      if (!row.length) return;
      const sz = FOC / (DEPTH[r] + CAM), deep = Math.max(...row.map((d) => d.rz)), top = oy + (prj0(0, DEPTH[r] + deep * 1.3)[1] - 40) * sc;
      let lo = 24, hi = W - 24;
      for (const c of keep) if (top < c.b) { if (c.l + c.r < W) lo = Math.max(lo, c.r + 16); else hi = Math.min(hi, c.l - 16); }
      const a = X(lo, sz), room = X(hi, sz) - a;
      let total = row.reduce((t, d) => t + 2.16 * d.rx, 0);
      if (total > room && room > 0) { const f = Math.max(0.4, room / total); row.forEach((d) => grow(d, f)); total *= f; }
      // opt.fill (Internet-facing, the map): a row narrower than its room grows to that share of it (at most twice), so the picture fills the open space
      if (opt.fill && room > 0 && total < room * opt.fill) { const f = Math.min(2, room * opt.fill / total); row.forEach((d) => grow(d, f)); total *= f; }
      const want = opt.shift ? -40 + opt.shift - total / 2 : -40 - total / 2;
      let x = Math.min(Math.max(want, a), a + Math.max(0, room - total));
      for (const d of row) { d.cx = x + 1.08 * d.rx; d.cz = DEPTH[r] + d.rz * (r ? 0.3 : 0.5); x += 2.16 * d.rx; }
      if (opt.hoods) {                                       // several networks: a row of plains never reaches into the row in front (final read SHOULD 1)
        const shift = Math.max(0, far + 60 - Math.min(...row.map((d) => d.cz - d.rz)));
        if (shift) row.forEach((d) => { d.cz += shift; });
        far = Math.max(far, ...row.map((d) => d.cz + d.rz));
      }
    });
    if (homeT && ds.length) clearAtHome(ds, grow, keep);
    return ds;
  }
  // Live's home looks down more than the frame's view, so its plains reach lower and higher on screen than the rows above
  // allowed for. Seen from that home, each plain (its rim and glow), the network's name over it and the pools' names under their
  // pools keep inside the host and clear of the cards (opt.keep), the point-of-view buttons with their hint, the 2D twin and the
  // steps (opt.clear), and a network's name never sits on another network's plain. The plains are tried at their full size first:
  // moved sideways and the rows further apart, then all a little smaller round the camera's pivot (as if seen from further
  // away, down to 40 %). The largest size with a placement clear of the cards, the boxes and the edge is kept, with the fewest
  // names on another plain at that size (the frame's view also allowed those); if no size is clear, the placement that touches least
  // (fitSearch, at most FIT_WORK plains scored). The answer is kept while the plains (to 4 %), the host and the boxes are the same, so a pick
  // found for plains up to 4 % different, or other pool sizes, can be reused and a pool's name may then sit a few px off
  const clearPicks = new Map();                               // key -> pick: Live lays out twice a paint (before and after centring), both kept
  let clearF = 1;                                            // the size the last fit kept (centring never trades size for the middle)
  function clearAtHome(ds, grow, keep) {
    const boxes = [...keep.map((c) => ({ l: c.l - 8, r: c.r + 8, t: -1e9, b: c.b + 8 })), ...(opt.clear?.() || [])];
    const home = { yaw: 0, tilt: homeT, k: 1, px: 0, pz: 0 }, was = ds.map((d) => ({ cx: d.cx, cz: d.cz, rx: d.rx, rz: d.rz, k: d.k }));
    const pv = pivOf(ds), span = Math.max(...was.map((d) => d.cx + d.rx)) - Math.min(...was.map((d) => d.cx - d.rx));
    const host = (p) => [ox + p[0] * sc, oy + p[1] * sc];
    const put = ([f, e, dx]) => ds.forEach((d, i) => {
      const o = was[i]; Object.assign(d, o); grow(d, f); d.cx = pv[0] + (o.cx - pv[0]) * f + dx * span; d.cz = pv[1] + (o.cz - pv[1]) * f * e;
    });
    const q4 = (v) => Math.round(Math.log(Math.max(1, Math.abs(v))) / 0.04) * Math.sign(v);   // the plains to 4 %: a new device rarely starts a new search
    const key = JSON.stringify([was.map((o) => [o.cx, o.cz, o.rx].map(q4)), ds.map((d) => d.h ? d.h.gs.length : 0), W, H, ox | 0, oy | 0,
      boxes.map((c) => [c.l, c.t, c.r, c.b].map(Math.round))]);
    if (clearPicks.has(key)) { const at = clearPicks.get(key); clearF = at[0]; put(at); return; }
    const out = (a) => a.l < 24 || a.r > W - 24 || a.t < 4 || a.b > H - 8;
    const meets = (a, c) => a.l < c.r && c.l < a.r && a.t < c.b && c.t < a.b;
    const inside = (pts, x, y) => { let on = false; for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) { const [xi, yi] = pts[i], [xj, yj] = pts[j]; if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) on = !on; } return on; };
    const touches = (ring, c) => ring.some((p) => p[0] > c.l && p[0] < c.r && p[1] > c.t && p[1] < c.b) || [[c.l, c.t], [c.r, c.t], [c.l, c.b], [c.r, c.b]].some(([x, y]) => inside(ring, x, y));
    function bad() {                                         // what the plains and their names touch, seen from Live's home
      const B = basis(home, pivOf(ds)), P = (x, z) => { const p = prjV(B, x, z); return p[2] > 0 ? host(p) : null; };
      const rings = ds.map((d) => { const ring = []; for (let a = 0; a < 32; a++) { const t = a / 32 * Math.PI * 2, p = P(d.cx + Math.cos(t) * d.rx * 1.06, d.cz + Math.sin(t) * d.rz * 1.06); if (p) ring.push(p); } return ring; });
      const rb = rings.map((ring) => (ring.length ? { l: Math.min(...ring.map((p) => p[0])), r: Math.max(...ring.map((p) => p[0])), t: Math.min(...ring.map((p) => p[1])), b: Math.max(...ring.map((p) => p[1])) } : null));
      const near = (j, c) => rb[j] && meets(rb[j], c) && touches(rings[j], c);   // the outline test only where the boxes meet
      let c = 0, l = 0;                                      // c: cards, boxes and the host's edge; l: names on another plain
      ds.forEach((d, i) => {
        const ring = rings[i];
        if (ring.length < 32) { c += 1; return; }
        const top = rb[i].t, m = (rb[i].l + rb[i].r) / 2;
        if (out(rb[i])) c += 1;
        c += boxes.filter((b) => near(i, b)).length;
        const name = { l: m - 110, r: m + 110, t: top - 100, b: top };   // the network's name, just over the rim
        c += boxes.filter((b) => meets(name, b)).length + (out(name) ? 1 : 0); l += rings.filter((o, j) => j !== i && near(j, name)).length;
        for (const h of d.h ? d.h.gs : []) {                 // each pool's name, just under the pool
          const [cx, cz, r] = hoodAt(d, h), q = [0, 1, 2, 3].map((k) => P(cx + Math.cos(k * Math.PI / 2) * r, cz + Math.sin(k * Math.PI / 2) * r * HZ)).filter(Boolean);
          if (!q.length) continue;
          const x = (Math.min(...q.map((p) => p[0])) + Math.max(...q.map((p) => p[0]))) / 2, y = Math.max(...q.map((p) => p[1])) + 4, lab = { l: x - 75, r: x + 75, t: y, b: y + 34 };
          c += boxes.filter((b) => meets(lab, b)).length + (out(lab) ? 1 : 0);
        }
      });
      return [c, l];
    }
    const F = [1, 0.95, 0.9, 0.85, 0.8, 0.75, 0.7, 0.65, 0.6, 0.55, 0.5, 0.45, 0.4], E = ds.length > 1 ? [1, 1.25, 1.5] : [1];
    const DX = [0, -0.08, 0.08, -0.16, 0.16, -0.24, 0.24, -0.32, 0.32];
    const { at } = fitSearch(F, E, DX, (at) => { put(at); return bad(); }, Math.max(1, Math.floor(FIT_WORK / ds.length)));
    if (clearPicks.size >= 8) clearPicks.delete(clearPicks.keys().next().value);
    clearPicks.set(key, at); clearF = at[0]; put(at);
  }


  // ---------- opt.plane: one wide plane; each group a zone (a column across the host, sized by its count, at least its name's width) ----------
  // The zones keep inside the host, under the top cards (opt.keep) and over the boxes along the foot (opt.clear); each device has a
  // cell in its zone's grid, in found order, a little off the grid by its id (the same id, the same place). Host px -> ground: toGround
  const PLANE_GAP = 36, PLANE_MINW = 190, CELL = 82;
  const hashOf = (str) => { let h = 2166136261; for (const ch of String(str)) { h ^= ch.charCodeAt(0); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967296; };
  const toGround = (xh, yh) => hostToGround(xh, yh, CAMK, { ox, oy, sc });
  function layoutPlane(nets) {
    const keep = opt.keep?.() || [], foot = (opt.clear?.() || []).filter((c) => c.t > H * .45), hz = oy + HOR * sc, L = 28, R = W - 28;
    // "The internet": top centre between the cards at the sides. A side card keeps to its half of the host (click-through 29 Nov: the
    // map's Internet layer card crosses the middle, so it is no side card); set before the zones, so an empty plane has it too
    const midTop = [Math.max(L, ...keep.filter((c) => c.l < W * .25 && c.r < W / 2).map((c) => c.r)), Math.min(R, ...keep.filter((c) => c.r > W * .75 && c.l > W / 2).map((c) => c.l))];
    sky = [((midTop[0] + midTop[1]) / 2 - ox) / sc, (Math.max(70, hz * .45) - oy) / sc];
    const zs = nets.filter((n) => n.devices.length);
    if (!zs.length) return [];
    // many zones (review b08ef45c SHOULD-2): the gaps narrow (to 8 px) and every zone stays on the host, however narrow
    const gap = zs.length > 1 ? Math.min(PLANE_GAP, Math.max(8, (R - L - zs.length * PLANE_MINW) / (zs.length - 1))) : 0, room = Math.max(1, R - L - gap * (zs.length - 1));
    const wt = zs.map((n) => n.devices.length ** .6);
    let px = wt.map((w) => w / wt.reduce((a, b) => a + b, 0) * room);
    for (let k = 0; k < 4; k++) {                            // a narrow zone gets its name's width; the others share what is left
      const small = px.map((w) => w < Math.min(PLANE_MINW, room / zs.length));
      const fixed = small.filter(Boolean).length * Math.min(PLANE_MINW, room / zs.length), rest = wt.reduce((a, w, i) => a + (small[i] ? 0 : w), 0);
      px = wt.map((w, i) => small[i] ? Math.min(PLANE_MINW, room / zs.length) : w / (rest || 1) * (room - fixed));
    }
    let x = L;
    // a zone's room: its column, under the cards that reach over it and over the boxes along the foot; or the column cut short
    // beside a card or a box, when that leaves the larger room (Live's tall step card, the 2D twin)
    const roomOf = (xl, xr) => {
      const over = (c) => c.l < xr && xl < c.r, bot = Math.min(H - 20, ...foot.filter(over).map((c) => c.t)) - 26;
      return { xl, xr, bot, top: Math.min(bot - 40, Math.max(hz + .3 * (bot - hz), ...keep.filter(over).map((c) => c.b + 96))) };   // 96: the zone's name under a card
    };
    const cut = (xl, xr, boxes) => { for (const c of boxes) if (c.l < xr && xl < c.r) { if (c.l + c.r < W) xl = Math.max(xl, c.r + 16); else xr = Math.min(xr, c.l - 16); } return [xl, xr]; };
    return zs.map((n, i) => {
      const xl0 = x, xr0 = x + px[i]; x = xr0 + gap;
      const tries = [[xl0, xr0], cut(xl0, xr0, keep), cut(xl0, xr0, foot.filter((c) => c.r - c.l < W * .5)), cut(...cut(xl0, xr0, keep), foot.filter((c) => c.r - c.l < W * .5))]
        .filter(([a, b]) => b - a >= Math.min(PLANE_MINW * .8, xr0 - xl0)).map(([a, b]) => roomOf(a, b));
      const { xl, xr, bot, top: top0 } = tries.reduce((a, b) => ((b.xr - b.xl) * (b.bot - b.top) > (a.xr - a.xl) * (a.bot - a.top) * 1.05 ? b : a));
      const list = n.devices.slice().sort(byFound), m = list.length, wz = Math.max(1, xr - xl - 24), dz0 = Math.max(1, bot - top0);   // ui-3's hunt: a tiny first paint gave NaN
      // a few devices stay together (a cell at most CELL px), the block in the middle of its column, a little low in its depth
      const cell = Math.min(CELL, Math.sqrt(wz * dz0 / m)), cols = Math.max(1, Math.min(m, Math.round(wz / cell))), rows = Math.ceil(m / cols);
      const cw = Math.min(wz / cols, cell * 1.3), chh = Math.min(dz0 / rows, cell), top = top0 + (dz0 - rows * chh) * .6, x0 = xl + 12 + (wz - cols * cw) / 2;
      const pos = new Map();
      list.forEach((v, j) => {
        const r = Math.floor(j / cols), c = j % cols, inRow = r === rows - 1 ? m - r * cols : cols, h1 = hashOf(v.id), h2 = hashOf(`${v.id}~`);
        const xh = x0 + (c + (cols - inRow) / 2 + .5 + (r % 2 ? .22 : -.22) + (h1 - .5) * .45) * cw, yh = top + (r + .5 + (h2 - .5) * .5) * chh;
        pos.set(v.id, toGround(Math.min(xr - 8, Math.max(xl + 8, xh)), yh));
      });
      const gx = [...pos.values()].map((p) => p[0]), gz = [...pos.values()].map((p) => p[1]);
      const cx = (Math.min(...gx) + Math.max(...gx)) / 2, cz = (Math.min(...gz) + Math.max(...gz)) / 2;
      return { n, i, c: m, k: 30, pos, cx, cz, rx: (Math.max(...gx) - Math.min(...gx)) / 2 + 50, rz: (Math.max(...gz) - Math.min(...gz)) / 2 + 40, lx: (xl + xr) / 2, ly: top - 18, xl, xr, top, bot };
    });
  }

  // build 9 frame C (Swayam 29 Nov 22:44 + 22:56), Live and the map: each network one ring with its subnet on it and its groups' rings
  // inside (nestPlan), each group's devices on orbits, the worst in the middle. The cards (opt.keep) and the boxes along the foot
  // (opt.clear) are sticky (stickBoxes) while the host keeps its size, so a card's words changing its height never moves the rings.
  // Laid out at home in host px, then every dot and every outline point taken to the ground the same way (toGround): from any view
  // a dot stays inside its group and a group inside its network.
  let stW = 0, stH = 0, stK = [], stF = [], netRings = [], fontMemo = null, planMemo = null, freeR = null;   // review BLOCKER 1: the fonts and the plan are kept while their inputs hold
  const RANK = { critical: 0, high: 1, medium: 2, low: 3, none: 4 };
  const rankOf = (v) => (M.deviceStatus(v, feed.state) === 'fragile' ? 6 : RANK[M.deviceMark(v).level] ?? 5);
  const fontOf = (e) => { const c = getComputedStyle(e); return `${c.fontStyle} ${c.fontWeight} ${c.fontSize} ${c.fontFamily}`; };
  const textW = (() => { let c = null; return (str, font) => { c ??= document.createElement('canvas').getContext('2d'); c.font = font; return c.measureText(str).width; }; })();
  const netSub = (m) => ` · ${fmt(m)} ${M.pl(m, 'device', 'devices')}`;
  function nameFonts(nets) {         // the name blocks as the page's styles set them (Live, the map, a phone): fonts, heights, the subnets' widths
    const mk = (cls, html) => { const e = document.createElement('div'); e.className = cls; e.style.cssText = 'visibility:hidden;left:-9999px;top:0'; e.innerHTML = html; labs.appendChild(e); return e; };
    const g = mk('at-lab', '<b>Xg</b><div>Xg</div>'), ns = nets.map((w) => mk('at-lab at-net', `<b>${esc(w.cidr || 'Network')}</b><span>${esc(netSub(w.m))}</span>`));
    const out = { name: fontOf(g.querySelector('b')), sub: fontOf(g.querySelector('div')), lh1: g.querySelector('b').offsetHeight, lhs: g.querySelector('div').offsetHeight,
      NH: Math.max(20, ...ns.map((e) => e.offsetHeight)), NW: Math.max(120, ...ns.map((e) => e.offsetWidth)) + 8 };
    g.remove(); ns.forEach((e) => e.remove()); return out;
  }
  function twoLines(str, font) {     // a name over two lines: the split whose longer line is shortest
    const ws = str.split(' '); let best = null;
    for (let i = 1; i < ws.length; i++) { const a = ws.slice(0, i).join(' '), b = ws.slice(i).join(' '), w = Math.max(textW(a, font), textW(b, font)); if (!best || w < best.w) best = { w, lines: [a, b] }; }
    return best;
  }
  function layoutNet(nets) {
    const L = 28, R = W - 28, hz = oy + HOR * sc;
    if (W !== stW || H !== stH) { stW = W; stH = H; stK = []; stF = []; }
    stK = stickBoxes(stK, (opt.keep?.() || []).map((c) => ({ l: c.l, r: c.r, t: -1e9, b: c.b })));
    stF = stickBoxes(stF, (opt.clear?.() || []).filter((c) => c.t > H * .45));
    const midTop = [Math.max(L, ...stK.filter((c) => c.l < W * .25 && c.r < W / 2).map((c) => c.r)), Math.min(R, ...stK.filter((c) => c.r > W * .75 && c.l > W / 2).map((c) => c.l))];
    sky = [((midTop[0] + midTop[1]) / 2 - ox) / sc, (Math.max(70, hz * .45) - oy) / sc];
    const zs = nets.filter((n) => n.devices.length); netRings = [];
    if (!zs.length) { MK = 1; freeR = null; return []; }   // no devices: no stale mark scale or free scene
    // the foot: a wide box (Live's steps, the map's device card) is the floor; a narrow one (the twin, the view buttons) is kept clear of
    const bot = Math.min(H - 16, ...stF.filter((c) => c.r - c.l > W * .5).map((c) => c.t)) - 16;
    const boxes = [...stK, ...stF.filter((c) => c.r - c.l <= W * .5).map((c) => ({ ...c, b: 1e9 }))];
    // the walls the rings are centred between: the boxes beside the ground (under the horizon, over the floor)
    const side = boxes.filter((c) => c.b > hz && c.t < bot), bl = Math.max(L, ...side.filter((c) => c.l + c.r < W).map((c) => c.r)), br = Math.min(R, ...side.filter((c) => c.l + c.r >= W).map((c) => c.l));
    const ws = []; for (const n of zs) { const id = n.net ?? n.cidr; let w = ws.find((x) => x.id === id); if (!w) ws.push(w = { id, cidr: n.cidr, groups: [], m: 0 }); w.groups.push(n); w.m += n.devices.length; }
    const fk = `${W}x${H}|${ws.map((w) => `${w.cidr}:${w.m}`).join(',')}`;
    if (fontMemo?.k !== fk) fontMemo = { k: fk, f: nameFonts(ws) };
    const f = fontMemo.f, info = new Map(zs.map((n) => {
      const nm = n.name || (n.cidr ? 'Network' : n.label), subW = textW(labCounts(n.devices, n.devices.length).text, f.sub), two = nm.includes(' ') ? twoLines(nm, f.name) : null;
      return [n, { nameW: Math.max(textW(nm, f.name), subW) + 8, nameW2: two ? Math.max(two.w, subW) + 8 : undefined, lines2: two?.lines }];
    }));
    const pin = [ws.map((w) => ({ groups: w.groups.map((n) => ({ m: n.devices.length, nameW: info.get(n).nameW, nameW2: info.get(n).nameW2, LH2: 2 * f.lh1 + f.lhs })) })),
      { W, hz, bot, bl, br, boxes, LH: f.lh1 + f.lhs, NH: f.NH, NW: f.NW }], pk = JSON.stringify(pin, (k, v) => (typeof v === 'number' ? Math.round(v) : v));
    if (planMemo?.k !== pk) planMemo = { k: pk, p: nestPlan(...pin) };
    const plan = planMemo.p, eL = Math.max(28, Math.min(NEST.EDGE, W * .04));
    freeR = { l: Math.max(bl, eL), r: Math.min(br, W - eL), t: hz + 4, b: bot, nh: f.NH };   // build 10: the free scene a turned view is framed in (host px)
    const ring = (x, y, a, b, n = 2) => Array.from({ length: 72 }, (_, t) => toGround(...ringPt(x, y, a, b, n, t / 36 * Math.PI)));
    const out = [], gys = plan.nets.flatMap((q) => q.groups.map((g) => (g.y - oy) / sc));
    MK = gys.length ? gys.reduce((a, y) => a + Math.max(.05, y - HOR) / (y - HG), 0) / gys.length : 1;   // build 10: the groups' mean (painted / lifted) size
    plan.nets.forEach((q, wi) => {
      const w = ws[wi];
      netRings.push({ cidr: w.cidr, sub: netSub(w.m), poly: ring(q.cx, q.cy, q.rx, q.ry, q.n), arc: (p) => { const m = Math.max(2, Math.ceil(96 * p)); return Array.from({ length: m + 1 }, (_, i) => toGround(...ringPt(q.cx, q.cy, q.rx, q.ry, q.n, -Math.PI / 2 + 2 * Math.PI * p * i / m))); }, lx: q.lab[0], ly: q.lab[1] });   // arc(p): the ring's first p, clockwise from its top (the progress)
      q.groups.forEach((g, gi) => {
        const n = w.groups[gi], list = n.devices.slice().sort((a, b) => rankOf(a) - rankOf(b) || byFound(a, b));   // the worst first: the middle
        const pos = new Map(list.map((v, j) => [v.id, toGround(g.x + g.pts[j][0], g.y + g.pts[j][1])]));
        const poly = ring(g.x, g.y, g.a, g.b), gx = poly.map((p) => p[0]), gz = poly.map((p) => p[1]), [cx, cz] = toGround(g.x, g.y);
        const orbits = (g.orb || []).map((r) => ring(g.x, g.y, r, r * g.oq));   // ring pack: each orbit drawn where its dots sit (a lone device: none)
        out.push({ n, i: out.length, c: list.length, k: 30, pos, cx, cz, rx: (Math.max(...gx) - Math.min(...gx)) / 2, rz: (Math.max(...gz) - Math.min(...gz)) / 2, poly, orbits, inNet: true, solo: q.groups.length === 1,
          lines: g.lines === 2 ? info.get(n).lines2 : null, lx: g.x, ly: g.base, nin: plan.pack === 'front', hf: g.orb?.length ? Math.max(0, g.orb[0] - NEST.DOT / 2 - 3) / g.a : 0, xl: g.x - g.a, xr: g.x + g.a, top: g.y - g.b, bot: g.y + g.b });
      });
    });
    return out;
  }

  function sync() {
    const s = feed.state;
    dists = layout(opt.districts());
    if (opt.floor && !opt.plane) {   // the map: the nearest row's middle stays 40 px above the card at the scene's foot; names cut off at the top come down if there is room
      const room = opt.floor() - 40 - (oy + Math.max(...dists.map((d) => prj0(d.cx, d.cz)[1])) * sc), top = labTop != null ? oy + labTop : oy + Math.min(...dists.map((d) => prj0(d.cx, d.cz + d.rz)[1])) * sc - 80;
      // opt.low (Internet-facing, item 6 29 Nov): the picture, from its highest name to its near rim, centred in the open space
      // between opt.ceil (the page head) and the floor; never below the floor (T31 review S1), its near rim 16 px above it;
      // taller than that gap: its top stays under the head (item 6 review nit A), the floor still wins
      const rim = oy + Math.max(...dists.map((d) => prj0(d.cx, d.cz - d.rz)[1])) * sc, mid = ((opt.ceil?.() ?? 0) + opt.floor()) / 2 - (top + rim) / 2;
      const dy = opt.low ? Math.min(Math.max(mid, (opt.ceil?.() ?? 0) - top), room, opt.floor() - 16 - rim) : room < 0 ? room : top < 8 ? Math.min(8 - top, room) : 0;
      if (dy) { oy += dy; dists = layout(opt.districts()); }
      // item 7 review finding 2: the second layout may let a row that a card held grow (opt.fill), so its near rim is read again;
      // below the floor's 16 px it is lifted once (moving up only meets the cards more, so the rows never grow back)
      const over = opt.low ? oy + Math.max(...dists.map((d) => prj0(d.cx, d.cz - d.rz)[1])) * sc - (opt.floor() - 16) : 0;
      if (over > 0) { oy -= over; dists = layout(opt.districts()); }
    }
    if (homeT && dists.length) {   // Swayam 29 Nov item 1: Live's plains sit in the middle of the free scene, not low and to the right
      const [dx, dy] = centreShift(), f0 = clearF, ox0 = ox, oy0 = oy;
      for (const k of [1, 0.5, 0]) {                         // the full move up or down, else half of it, else none: whichever keeps the plains' size
        if (Math.abs(dx) <= 2 && Math.abs(dy * k) <= 2) break;
        ox = ox0 + dx; oy = oy0 + Math.round(dy * k); dists = layout(opt.districts());
        if (clearF >= f0) break;
      }
      if (clearF < f0) { ox = ox0; oy = oy0; dists = layout(opt.districts()); }   // no centred place keeps the size: stay where it was
    }
    const next = new Map();
    // NEXT 251 follow-up (pen 30 Nov): a held Stop's why (opt.heldWhy: the page's unconfirmed.js words(ctx)?.why) comes before
    // 'no version was read' in the not-checked words (tooltip, card, Live's count), as whyNot does on the pages
    const hw = opt.heldWhy?.() || '';
    for (const d of dists) {
      // opt.hoods: each light in its type's pool (spread from the pool's middle in found order); otherwise one disc per network
      const q = d.h ? d.rx / d.h.R : 0, at = d.h ? new Map(d.h.gs.flatMap((g) => g.list.map((v, i) => [v, [g, i]]))) : null;
      const list = d.h ? d.h.gs.flatMap((g) => g.list) : d.n.devices.slice().sort(byFound);
      list.forEach((v, i) => {
        let r = d.k * Math.sqrt(i + 0.5), a = i * 2.39996 + d.i, cx = d.cx, cz = d.cz;
        if (at) { const [g, j] = at.get(v); r = q * 0.95 * g.sp * Math.sqrt(j + 0.5); a = j * 2.39996; cx = d.cx + g.u * q; cz = d.cz + g.w * q * HZ; }
        if (d.pos) { [cx, cz] = d.pos.get(v.id); r = 0; }   // opt.plane: its cell in the zone
        const mk = M.deviceMark(v), status = M.deviceStatus(v, s);
        const lit = M.deviceChecked(v, s);   // NEXT 232: the one rule Home's "devices checked" reads too (model.js)
        next.set(v.id, { id: v.id, v, d, x: cx + Math.cos(a) * r, z: cz + Math.sin(a) * r * (at ? HZ : 0.5), level: mk.level, sure: mk.sure, kevNoScore: M.kevNoScore(v.vulns, mk.level), kevWord: M.kevWord(v.vulns, mk.level), wordSure: M.wordSure(v, mk), status, lit, nover: M.noVersionRead(v, s) ? (hw || M.noVersionWhy(s)) : status === 'not-checked' ? hw : '',   // pen 30 Nov 3b
          lift: opt.tall && lit && !opt.plane ? (LIFT[mk.level] ?? LIFT.unknown) * (opt.view?.lift ?? 1) : 0, recent: s.phase.live && s.clock - Math.max(v.found_t || 0, v.updated_t || 0) <= RECENT_S,
          inet: M.classOf(v) === 'internet', name: M.nameOf(v), cls: M.classOf(v), cves: v.vulns.length, kev: M.hasKev(v) });
      });
    }
    const now = performance.now(), glide = moving() && recs.size > 0;   // never while held, reduced motion or hidden: the still frame
    for (const r of next.values()) {
      const old = recs.get(r.id);
      if (old && glide) { const [x, z] = at(old, now); if (Math.hypot(x - r.x, z - r.z) > .5) Object.assign(r, { fx: x, fz: z, t0: now }); else if (old.t0) Object.assign(r, { fx: old.fx, fz: old.fz, t0: old.t0 }); }
      if (old?.born && now - old.born < DROP_MS) r.born = old.born;
      else if (!old && glide) r.born = now;
    }
    recs = next;
    const done = s.stages?.filter((st) => st.state === 'done').length || 0;
    if (opt.hoods && stepsDone != null && done > stepsDone) rippleAt = performance.now();   // a step finished: a ripple rolls out (drawn only while alive)
    stepsDone = done;
    if (dists.length) piv = pivOf(dists);
    const held = !twRaf && Object.keys(fitFor).find((n) => sameCam(cam, fitFor[n]));   // build 10: a framed view follows the ring as it grows
    if (held) { fitFor = { [held]: fitView(VW[held]) }; Object.assign(cam, fitFor[held]); }
    aim();
    order = dists.flatMap((d) => [...recs.values()].filter((r) => r.d === d).map((r) => r.id));
    if (foc && !recs.has(foc)) foc = null;
  }

  // Live (item 1, Swayam 29 Nov): how far to move the scene so the plains, seen from home with the network's name over them and the
  // pools' names under them, are centred across the host and between its top and the boxes along its foot (the steps, the twin)
  function centreShift() {
    const B = basis({ yaw: 0, tilt: homeT, k: 1, px: 0, pz: 0 }, pivOf(dists)), xs = [], ys = [];
    for (const d of dists) for (let a = 0; a < 32; a++) {
      const t = a / 32 * Math.PI * 2, p = prjV(B, d.cx + Math.cos(t) * d.rx * 1.06, d.cz + Math.sin(t) * d.rz * 1.06);
      if (p[2] > 0) { xs.push(ox + p[0] * sc); ys.push(oy + p[1] * sc); }
    }
    if (!xs.length) return [0, 0];
    const l = Math.min(...xs), r = Math.max(...xs), t = Math.min(...ys) - 90, b = Math.max(...ys) + 30;   // 90: the network's name; 30: a pool's name
    const foot = Math.min(H, ...(opt.clear?.() || []).filter((c) => c.t > H / 2 && c.l < W / 2).map((c) => c.t));
    const dy = (foot - (b - t)) / 2 - t, dx = W / 2 - (l + r) / 2;
    return [Math.round(dx), Math.round(Math.max(dy, 8 - t))];
  }

  // ---------- size: the scene covers the host; the page's cards sit on top ----------
  let W = 0, H = 0, dpr = 1, sc = 1, ox = 0, oy = 0, stepsDone = null, rippleAt = -1e9;
  function measureHost() {
    const r = cv.getBoundingClientRect(); W = Math.max(1, Math.round(r.width)); H = Math.max(1, Math.round(r.height)); dpr = Math.min(2, window.devicePixelRatio || 1);
    sc = Math.max(W / W0, H / H0); ox = (W - W0 * sc) / 2; oy = Math.min(0, (H - H0 * sc) / 2) - (FIELD ? Math.round(H * .1) : 0);   // Live and the map (finish item 1; frame C at every height): the horizon a tenth higher, more ground for the rings
    const hzAt = FIELD && opt.horizon ? opt.horizon() : null;   // frame C: a page may set where its horizon sits (host px), e.g. the map just under its find card
    if (Number.isFinite(hzAt)) oy = Math.min(oy, hzAt - HOR * sc);
    if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); bgKey = ''; }
  }
  const toHost = (x, y) => [ox + x * sc, oy + y * sc];

  // ---------- paint: the still scene (sky, ground, pools of light) is cached; the lights are drawn on each repaint ----------
  let bgCan = null, bgKey = '';
  function paintGround(g) {
    const sh = V ? V.hz - HG : 0, spin = V ? -cam.yaw * 640 : 0;   // the camera: the sky follows the horizon, the stars the turn
    if (sh) { g.fillStyle = '#060A18'; g.fillRect(-W0, -H0, W0 * 3, H0 * 3); g.save(); g.translate(0, sh); }
    const bg = g.createLinearGradient(0, 0, 0, H0); bg.addColorStop(0, '#03050B'); bg.addColorStop((HOR + 12) / H0, '#071028'); bg.addColorStop((HOR + 138) / H0, '#0B1736'); bg.addColorStop(1, '#060A18');
    g.fillStyle = bg; g.fillRect(-W0, -H0, W0 * 3, H0 * 2.4);
    const sky = g.createRadialGradient(CX, HOR + 40, 40, CX, HOR + 40, 900); sky.addColorStop(0, 'rgba(60,110,190,.32)'); sky.addColorStop(.45, 'rgba(30,50,110,.12)'); sky.addColorStop(1, 'rgba(0,0,0,0)');
    g.fillStyle = sky; g.fillRect(-W0, -H0, W0 * 3, H0 * 2.4);
    for (let i = 0; i < 140; i++) { const x = (((i * 197.3 + spin) % W0) + W0) % W0, y = (i * 83.7) % (HOR - 20); g.fillStyle = `rgba(220,230,255,${0.12 + (i % 7) * 0.05})`; const p = i % 11 === 0 ? 2 : 1; g.fillRect(x, y, p, p); }
    const au = g.createLinearGradient(0, HOR - 120, 0, HOR + 10); au.addColorStop(0, rgba(COL.live, 0)); au.addColorStop(.7, rgba(COL.live, .08)); au.addColorStop(1, 'rgba(169,155,255,.10)');
    g.fillStyle = au; g.fillRect(-W0, HOR - 120, W0 * 3, 130);
    if (opt.plane) {                                         // the plane: a lit ground from the horizon down, its edge a thin line of light
      // Live (finish pass item 1): the ground fades in from above the horizon, with no hard line across the top
      const h0 = FIELD ? HOR - 70 : HOR, pl = g.createLinearGradient(0, h0, 0, H0);
      if (FIELD) { pl.addColorStop(0, 'rgba(84,118,186,0)'); pl.addColorStop(.16, 'rgba(70,104,172,.34)'); pl.addColorStop(.55, 'rgba(24,42,92,.20)'); pl.addColorStop(1, 'rgba(6,10,24,0)'); }
      else { pl.addColorStop(0, 'rgba(84,118,186,.44)'); pl.addColorStop(.1, 'rgba(58,90,156,.32)'); pl.addColorStop(.55, 'rgba(24,42,92,.20)'); pl.addColorStop(1, 'rgba(6,10,24,0)'); }
      g.fillStyle = pl; g.fillRect(-W0, h0, W0 * 3, H0 * 1.4);
      if (!FIELD) { g.fillStyle = 'rgba(160,192,250,.24)'; g.fillRect(-W0, HOR, W0 * 3, 1.2); }
    }
    if (sh) g.restore();
    for (const d of dists) {
      const [sx, sy, s] = prj(d.cx, d.cz);
      if (!(s > 0)) continue;
      if (V) {                                               // turned: the pool is the district's own outline on the ground, as projected
        const R0 = Math.max(...[[d.rx, 0], [-d.rx, 0], [0, d.rz], [0, -d.rz]].map(([a, b]) => { const p = prj(d.cx + a * 1.25, d.cz + b * 1.25); return Number.isFinite(p[0]) ? Math.hypot(p[0] - sx, p[1] - sy) : 0; }));
        const rg = g.createRadialGradient(sx, sy, 0, sx, sy, Math.max(1, R0)); rg.addColorStop(0, rgba(COL.live, .16)); rg.addColorStop(1, rgba(COL.live, 0));
        g.fillStyle = rg; ellipse(g, d, 0, 1.25); g.fill(); if (d.h) paintHoods(g, d); continue;
      }
      const rg = g.createRadialGradient(sx, sy, 0, sx, sy, d.rx * s * 1.25);
      rg.addColorStop(0, opt.plane ? 'rgba(150,180,255,.10)' : rgba(COL.live, .16)); rg.addColorStop(1, opt.plane ? 'rgba(150,180,255,0)' : rgba(COL.live, 0));
      g.save(); g.translate(sx, sy); g.scale(1, (d.rz / d.rx) * .62); g.translate(-sx, -sy); g.fillStyle = rg; g.beginPath(); g.arc(sx, sy, d.rx * s * 1.25, 0, 7); g.fill(); g.restore();
      if (d.h) paintHoods(g, d);
    }
    // Live (finish pass item 2): a lit outline round each zone, close to its devices (layoutField's pad), so zones never overlap
    if (FIELD) {                                             // build 9 frame C: each network's ring, its groups' rings inside it, faint orbits
      for (const n of netRings) { polyPath(g, n.poly); g.fillStyle = rgba(COL.live, .035); g.fill(); for (const [w, a] of [[10, .06], [1.6, .6]]) { polyPath(g, n.poly); g.strokeStyle = rgba(COL.live, a); g.lineWidth = w; g.stroke(); } }
      for (const d of dists) {
        if (!d.poly) continue;
        polyPath(g, d.poly); g.fillStyle = 'rgba(150,180,255,.05)'; g.fill();
        for (const [w, a] of [[6, .06], [1.2, .42]]) { polyPath(g, d.poly); g.strokeStyle = rgba(COL.live, a); g.lineWidth = w; g.stroke(); }
        for (const o of d.orbits) { polyPath(g, o); g.strokeStyle = rgba(COL.live, .15); g.lineWidth = .9; g.stroke(); }
      }
    }
    for (let z = 1900; z >= -40; z -= 34) for (let x = -1500; x <= 1500; x += 34) {
      const [sx, sy, s] = prj(x, z); if (!(s > 0) || sx < -10 - ox / sc || sx > W0 + 10 - ox / sc || sy > H0 + 5) continue;
      let lit = 0; for (const d of dists) { const q = ((x - d.cx) / d.rx) ** 2 + ((z - d.cz) / d.rz) ** 2; if (q < 1.25) lit = Math.max(lit, 1 - q / 1.25); }
      const fog = Math.max(0, 1 - z / 2000) * (V ? clamp((1500 - Math.abs(x)) / 400, 0, 1) * clamp((z + 40) / 200, 0, 1) : 1), a = (0.17 + lit * 0.75) * fog, r = Math.max(.8, 2.1 * s);
      g.fillStyle = lit && !opt.plane ? rgba(COL.live, a) : `rgba(150,175,235,${(opt.plane ? (0.12 + lit * 0.3) * fog : a) * .9})`; g.fillRect(sx - r / 2, sy - r / 2, r, r);
    }
  }
  const hoodAt = (d, h) => { const q = d.rx / d.h.R; return [d.cx + h.u * q, d.cz + h.w * q * HZ, h.r * q]; };   // a pool's middle and radius on the ground
  function oval(g, cx, cz, rx, rz) {                         // a ring on the ground, as projected (the part behind a turned eye left out)
    g.beginPath(); let on = false;
    for (let t = 0; t <= 72; t++) { const a = t / 72 * Math.PI * 2, [x, y] = prj(cx + Math.cos(a) * rx, cz + Math.sin(a) * rz); if (!Number.isFinite(x)) { on = false; continue; } if (on) g.lineTo(x, y); else g.moveTo(x, y); on = true; }
  }
  function paintHoods(g, d) {                                // opt.hoods (still, cached with the ground): each pool's light, its rim, a dashed path to the middle
    const [mx, my, ms] = prj(d.cx, d.cz);
    for (const h of d.h.gs) {
      const [cx, cz, r] = hoodAt(d, h), [sx, sy, s] = prj(cx, cz); if (!(s > 0)) continue;
      const R0 = Math.max(1, ...[[r, 0], [-r, 0], [0, r * HZ], [0, -r * HZ]].map(([a, b]) => { const p = prj(cx + a * 1.3, cz + b * 1.3); return Number.isFinite(p[0]) ? Math.hypot(p[0] - sx, p[1] - sy) : 0; }));
      const rg = g.createRadialGradient(sx, sy, 0, sx, sy, R0); rg.addColorStop(0, rgba(COL.live, .13)); rg.addColorStop(1, rgba(COL.live, 0));
      g.fillStyle = rg; oval(g, cx, cz, r * 1.3, r * 1.3 * HZ); g.fill();
      oval(g, cx, cz, r + 8, (r + 8) * HZ); g.strokeStyle = rgba(COL.live, .22); g.lineWidth = 1; g.stroke();
      if (d.h.gs.length > 1 && ms > 0) { g.save(); g.setLineDash([3, 5]); g.strokeStyle = rgba(COL.live, .10); g.beginPath(); g.moveTo(mx, my); g.lineTo(sx, sy); g.stroke(); g.restore(); }
    }
  }
  function ground() {
    const key = `${cv.width}x${cv.height}:${sc.toFixed(4)}:${ox | 0}:${oy | 0}:${V ? `${cam.yaw},${cam.tilt},${cam.k},${cam.px},${cam.pz}` : 'home'}:${dists.map((d) => `${d.cx | 0},${d.cz | 0},${d.rx | 0}${d.h ? `/${d.h.gs.map((h) => `${h.id}${h.list.length}`).join('.')}` : ''}`).join(';')}`;
    if (bgKey === key && bgCan) return bgCan;
    if (bgCan && !V && !camRaf && !drag && moving() && bgCan.width === cv.width && bgCan.height === cv.height) { [fadeCan, bgCan] = [bgCan, fadeCan]; fadeAt = performance.now(); }   // at home only: a turning eye is no change of plains
    bgCan = bgCan || document.createElement('canvas'); bgCan.width = cv.width; bgCan.height = cv.height;
    const g = bgCan.getContext('2d'); g.setTransform(dpr * sc, 0, 0, dpr * sc, dpr * ox, dpr * oy); paintGround(g); bgKey = key; glowKey = key;
    return bgCan;
  }
  let fadeCan = null, fadeAt = -1e9;
  // district index -> {c: canvas, key}: its three glowing strokes at full alpha, redrawn only when the ground's key changed; the
  // canvases are kept and reused (a turning camera redraws into them, never allocates new ones)
  const glows = new Map();
  let glowKey = '';
  function glowLayer(d) {
    let e = glows.get(d.i);
    if (e && e.key === glowKey) return e.c;
    if (!e) { e = { c: document.createElement('canvas'), key: '' }; glows.set(d.i, e); }
    const c = e.c;
    if (c.width !== cv.width || c.height !== cv.height) { c.width = cv.width; c.height = cv.height; }
    const g = c.getContext('2d'); g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, c.width, c.height);
    g.setTransform(dpr * sc, 0, 0, dpr * sc, dpr * ox, dpr * oy);
    for (let w = 0; w < 3; w++) { ellipse(g, d, w * 10); g.strokeStyle = rgba(COL.live, [.55, .22, .1][w]); g.lineWidth = [2.2, 6, 14][w]; g.shadowColor = COL.live; g.shadowBlur = 24; g.stroke(); }
    e.key = glowKey;
    return c;
  }
  // where a device is drawn now: gliding from where it was to its new place over EASE_MS (only while the scene moves at all)
  function at(r, now) {
    const p = r.t0 ? (now - r.t0) / (FIELD ? FIELD_EASE_MS : EASE_MS) : 1;
    if (p >= 1) return [r.x, r.z];
    const e = ease(p);
    return [r.fx + (r.x - r.fx) * e, r.fz + (r.z - r.fz) * e];
  }
  function polyPath(g, pts, open = false) {                  // a shape on the ground (ground points), through the camera like the lights; open: a line, not closed
    g.beginPath(); let on = false;
    for (const [x, z] of pts) {
      const [sx, sy] = prj(x, z);
      if (!Number.isFinite(sx)) { on = false; continue; }    // a turned view: the part behind the eye is left out
      if (on) g.lineTo(sx, sy); else g.moveTo(sx, sy); on = true;
    }
    if (!open) g.closePath();
  }
  function ellipse(g, d, grow = 0, p = 1) {                  // p: a share of the district's size (the pulse; a turned view's pool)
    g.beginPath(); let on = false;
    for (let t = 0; t <= 120; t++) {
      const a = t / 120 * Math.PI * 2, [sx, sy] = prj(d.cx + Math.cos(a) * (d.rx * p + grow), d.cz + Math.sin(a) * (d.rz * p + grow * .5));
      if (!Number.isFinite(sx)) { on = false; continue; }    // a turned view: the part behind the eye is left out
      if (on) g.lineTo(sx, sy); else g.moveTo(sx, sy); on = true;
    }
  }
  function beam(g, d, t) {                                   // one turn per 11 s round the middle: it says only "a step is running" (no device, no event)
    const [mx, my, ms] = prj(d.cx, d.cz); if (!(ms > 0)) return;
    const ang = t * Math.PI * 2 / 11 + d.i, pt = (a) => prj(d.cx + Math.cos(a) * d.rx, d.cz + Math.sin(a) * d.rz);
    g.save();
    for (let i = 0; i < 30; i++) {
      const p1 = pt(ang - i * .03), p2 = pt(ang - (i + 1) * .03); if (!Number.isFinite(p1[0]) || !Number.isFinite(p2[0])) continue;
      g.beginPath(); g.moveTo(mx, my); g.lineTo(p1[0], p1[1]); g.lineTo(p2[0], p2[1]); g.closePath(); g.fillStyle = rgba(COL.live, .14 * (1 - i / 30)); g.fill();
    }
    const p = pt(ang); if (Number.isFinite(p[0])) { g.strokeStyle = rgba(COL.live, .7); g.lineWidth = 1.6; g.beginPath(); g.moveTo(mx, my); g.lineTo(p[0], p[1]); g.stroke(); }
    const rp = (performance.now() - rippleAt) / 2400;          // a step finished in the last 2.4 s: a ring rolls out from the middle
    if (rp >= 0 && rp < 1) { ellipse(g, d, 0, .05 + .95 * rp); g.strokeStyle = rgba(COL.live, .5 * (1 - rp)); g.lineWidth = 2; g.stroke(); }
    g.restore();
  }
  // opt.plane, Live: one aqua ring on the plane round every device; its size says how far the step is: the feed's own count for the
  // step (liveStep done of of) when it has one, else the scan's estimate (state.progress); none when neither is known or the scan is
  // not live. It eases to a new size (no jump on a refresh); held, still or with reduced motion it is drawn at its size at once
  let ringNow = null, ringLast = 0;
  function ringShare() {
    const s = feed.state; if (!opt.plane || !opt.alive?.() || !s.phase.live || !recs.size) return null;   // never while a Stop is out or the slot is unread
    const ls = s.liveStep; if (Number.isInteger(ls?.done) && ls.of > 0) return { share: clamp(ls.done / ls.of, 0, 1), kind: 'step', done: ls.done, of: ls.of };
    return s.progressKnown === false ? null : { share: clamp(s.progress || 0, 0, 1), kind: 'scan' };
  }
  // the field's progress (build 10, Swayam 23:54 "a second huge ring"): each network ring's own line lit clockwise from its top, as far as the step is
  const progArcs = () => netRings.map((n) => n.arc(clamp(ringNow ?? 0, 0, 1)));
  function ringBox() {
    const xs = [...recs.values()].map((r) => r.x), zs = [...recs.values()].map((r) => r.z), x0 = Math.min(...xs), x1 = Math.max(...xs), z0 = Math.min(...zs), z1 = Math.max(...zs);
    // Live's field (feat/ui-live-polish): a closer ring round the dense block, so it keeps off the step card and the steps at 1366
    const cz = (z0 + z1) / 2, B = Math.min((z1 - z0) / 2 * (FIELD ? 1.12 : 1.3) + (FIELD ? 34 : 50), cz + CAM - 90);
    return { cx: (x0 + x1) / 2, cz, A: (x1 - x0) / 2 * (FIELD ? 1.08 : 1.18) + (FIELD ? 48 : 70), B: Math.max(30, B) };
  }
  const ringSize = (now, still) => {
    const r = ringShare(); if (!r) { ringNow = null; return null; }
    if (ringNow == null || still) ringNow = r.share; else ringNow += (r.share - ringNow) * (1 - Math.exp(-Math.min(250, now - ringLast) / 900));
    ringLast = now; return .06 + .94 * Math.sqrt(clamp(ringNow, 0, 1));
  };
  let ringF = null;
  function sweep(g, still, now) {
    ringF = ringSize(now, still); if (ringF == null) return;
    if (FIELD && netRings.length) {   // build 10: no second ring on the field; its network ring's line fills as the step goes (progArcs)
      for (const p of progArcs()) for (const [w, a] of [[16, .07], [6, .2], [2.6, .9]]) { polyPath(g, p, true); g.strokeStyle = rgba(COL.live, a); g.lineWidth = w; g.lineCap = 'round'; g.stroke(); }
      return;
    }
    const b = ringBox();
    for (const [w, a] of [[16, .07], [6, .2], [2.2, .8]]) { oval(g, b.cx, b.cz, b.A * ringF, b.B * ringF); g.strokeStyle = rgba(COL.live, a); g.lineWidth = w; g.stroke(); }
  }
  // Live (feat/ui-live-polish item 1, Swayam 29 Nov 19:05: "orbs must glow and breathe ... soft halo, beam fading upward"): news in the
  // last minute is a soft ring of light (no hard stroke) with a thin beam fading upward; it breathes only while the scene moves, each
  // device a little out of step with the others (by its id); held or still it is drawn at a steady strength
  function halo(g, sx, sy, s, r, t, still) {
    const b = still ? .85 : .6 + .4 * Math.sin(t * 1.7 + hashOf(r.id) * 6.283), R1 = 13 * s + 9;
    const hg = g.createRadialGradient(sx, sy, R1 * .25, sx, sy, R1);
    hg.addColorStop(0, rgba(COL.live, 0)); hg.addColorStop(.62, rgba(COL.live, .36 * b)); hg.addColorStop(1, rgba(COL.live, 0));
    g.fillStyle = hg; g.beginPath(); g.arc(sx, sy, R1, 0, 7); g.fill();
    const h = 110 * s + 14, bm = g.createLinearGradient(0, sy - h, 0, sy); bm.addColorStop(0, rgba(COL.live, 0)); bm.addColorStop(1, rgba(COL.live, .34 * b));
    g.fillStyle = bm; g.fillRect(sx - .9, sy - h, 1.8, h);
  }
  // a device with no level yet (grey, or the fragile colour): a soft glowing orb under its mark, breathing a little while the scene moves
  function orb(g, sx, sy, s, c, r, t, still) {
    const b = still ? 1 : .8 + .2 * Math.sin(t * 1.3 + hashOf(r.id) * 6.283), R1 = 11 * s + 7;
    const og = g.createRadialGradient(sx, sy, 0, sx, sy, R1); og.addColorStop(0, rgba(c, .42 * b)); og.addColorStop(.45, rgba(c, .16 * b)); og.addColorStop(1, rgba(c, 0));
    g.fillStyle = og; g.beginPath(); g.arc(sx, sy, R1, 0, 7); g.fill();
  }
  function paint() {
    const t0 = performance.now();
    paintOnce();
    paintAvg = paintAvg * .9 + (performance.now() - t0) * .1;
    frameMs = paintAvg > SLOW_MS ? HALF_MS : paintAvg < FAST_MS ? 0 : frameMs;
  }
  function paintOnce() {
    const s = feed.state, isLive = s.phase.live, g = cv.getContext('2d'), still = !moving(), now = performance.now(), t = now / 1000, calm = calmOn();
    g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, cv.width, cv.height); g.drawImage(ground(), 0, 0);
    const fp = (now - fadeAt) / FADE_MS;                  // a new ground (the plains moved or grew): the old one fades out over it
    if (fadeCan && fp < 1 && !still) { g.globalAlpha = 1 - ease(fp); g.drawImage(fadeCan, 0, 0); g.globalAlpha = 1; }
    g.setTransform(dpr * sc, 0, 0, dpr * sc, dpr * ox, dpr * oy);
    if (opt.plane) sweep(g, still, now);
    for (const d of opt.plane ? [] : dists) {              // the edge of each district: a glowing ring while the scan runs, a faint line after
      if (isLive) {
        // opt.alive: the ring breathes and a pulse crosses the district while a stage runs; still otherwise (the frame's look). The three
        // glowing strokes are drawn once into glowLayer() (a 24 px shadow blur per stroke per frame cost frames); each frame sets its alpha
        const b = still ? 1 : .78 + .22 * Math.sin(t * 1.85 + d.i);
        g.save(); g.setTransform(1, 0, 0, 1, 0, 0); g.globalAlpha = b; g.drawImage(glowLayer(d), 0, 0); g.restore();
        if (!still && !d.h) { const p = (t / 4.2 + d.i * .37) % 1; g.save(); ellipse(g, d, 0, .08 + .92 * p); g.strokeStyle = rgba(COL.live, .42 * (1 - p)); g.lineWidth = 1.6; g.stroke(); g.restore(); }
        if (!still && d.h) beam(g, d, t);                  // opt.hoods: the beam turns and a finished step's ripple rolls out, only while alive
      }
      else { ellipse(g, d); g.strokeStyle = rgba(COL.live, .22); g.lineWidth = 1.2; g.stroke(); }
    }
    const dep = V ? (r) => (r.x - V.e[0]) * V.f[0] - V.e[1] * V.f[1] + (r.z - V.e[2]) * V.f[2] : (r) => r.z;   // far first, as the eye sees them
    const list = [...recs.values()].sort((a, b) => dep(b) - dep(a)), busy = still ? null : opt.busy?.();
    for (const r of list) {
      const [x, z] = still ? [r.x, r.z] : at(r, now), drop = still || !r.born ? 1 : ease((now - r.born) / DROP_MS);   // held or still: every device at its place
      const [sx, gy0, s] = prj(x, z), bob = opt.plane && !still ? Math.sin(t * .5 + hashOf(r.id) * 6.283) * 2.2 * s : 0, gy = gy0 + bob;   // opt.plane: a slow drift while alive
      const sy = gy - r.lift * s - (1 - drop) * 70 * s;      // a new device drops in from above its place
      if (!(s > 0)) continue;                                // behind a turned eye
      if (busy?.has(r.id)) {                                 // the running step is checking this device now (the feed's live count): it pulses
        if (opt.plane) { const h = 190 * s + 20, bm = g.createLinearGradient(0, sy - h, 0, sy); bm.addColorStop(0, rgba(COL.live, 0)); bm.addColorStop(1, rgba(COL.live, .6)); g.fillStyle = bm; g.fillRect(sx - 1.6, sy - h, 3.2, h); }
        // a soft glow, no line (Swayam 30 Nov 12:07: wide pulse circles crossed the group rings and read as orbits); it stays near its dot
        g.save(); const p = (t * .75) % 1, rr = (5 + 7 * ease(p)) * s + 3, gl = g.createRadialGradient(sx, sy, 0, sx, sy, rr); gl.addColorStop(0, rgba(COL.live, .55 * (1 - p) + .15)); gl.addColorStop(1, rgba(COL.live, 0));
        g.fillStyle = gl; g.beginPath(); g.arc(sx, sy, rr, 0, 7); g.fill(); g.restore();
      }
      g.save(); if (dim(r)) g.globalAlpha = .16; if (drop < 1) g.globalAlpha *= drop;
      if (r.status === 'fragile' && FIELD) orb(g, sx, sy, s, COL.fragile, r, t, still);
      if (r.status === 'fragile') { g.beginPath(); g.arc(sx, sy, (opt.plane ? 5 : 3.6) * s + 1.5, 0, 7); g.strokeStyle = rgba(COL.fragile, .85); g.lineWidth = 1.2; g.setLineDash([2, 2]); g.stroke(); g.setLineDash([]);
        if (FIELD) { g.beginPath(); g.arc(sx, sy, 2.4 * s + 1.2, 0, 7); g.fillStyle = rgba(lc(r), .62); g.fill(); }   // finish pass item 3: a dim dot in its level colour
      }
      else if (!r.lit) {
        if (FIELD) orb(g, sx, sy, s, COL.wait, r, t, still);   // grey until known, but a soft glowing orb (item 1)
        if (r.status === 'not-checked') { g.beginPath(); g.arc(sx, sy, 2.8 * s + 1.4, 0, 7); g.strokeStyle = rgba(COL.wait, .7); g.lineWidth = 1.2; g.stroke(); }
        else { g.beginPath(); g.arc(sx, sy, 2.4 * s + 1, 0, 7); g.fillStyle = rgba(COL.wait, .45); g.fill(); }
      } else {
        if (calm && r.lit && r.level === 'critical') {   // finish pass item 5: a finished scan settles; a critical device pulses gently
          const p = .5 + .5 * Math.sin(t * 2.1 + hashOf(r.id) * 6.283), R1 = (24 + 10 * p) * s + 10, cg = g.createRadialGradient(sx, sy, 0, sx, sy, R1);
          cg.addColorStop(0, rgba(COL.critical, .26 * p)); cg.addColorStop(1, rgba(COL.critical, 0)); g.fillStyle = cg; g.beginPath(); g.arc(sx, sy, R1, 0, 7); g.fill();
        }
        const c = lc(r), a = r.sure ? 1 : .55, rad = (r.level === 'none' ? 11 : 16) * s * (opt.plane ? 1.35 : 1) + 6;
        if (r.lift) {                                      // the map: a pole from the ground up to the light
          const pg = g.createLinearGradient(0, sy, 0, gy); pg.addColorStop(0, rgba(c, .8 * a)); pg.addColorStop(1, rgba(c, 0));
          g.fillStyle = pg; g.fillRect(sx - 1, sy, 2, gy - sy);
        }
        const glow = g.createRadialGradient(sx, sy, 0, sx, sy, rad); glow.addColorStop(0, rgba(c, a)); glow.addColorStop(.25, rgba(c, .66 * a)); glow.addColorStop(1, rgba(c, 0));
        g.fillStyle = glow; g.beginPath(); g.arc(sx, sy, rad, 0, 7); g.fill();
        if (opt.plane && BEAM[r.level]) {                  // opt.plane: a beam over the light, taller = worse
          const h = BEAM[r.level] * s + 8, pg = g.createLinearGradient(0, sy - h, 0, sy); pg.addColorStop(0, rgba(c, 0)); pg.addColorStop(1, rgba(c, .9 * a));
          g.fillStyle = pg; g.fillRect(sx - 1.2, sy - h, 2.4, h);
        } else if (!opt.tall && !opt.plane && (r.level === 'critical' || r.level === 'high')) {
          const h = (r.level === 'critical' ? 150 : 80) * s + 10, pg = g.createLinearGradient(0, sy - h, 0, sy); pg.addColorStop(0, rgba(c, 0)); pg.addColorStop(1, rgba(c, .86 * a));
          g.fillStyle = pg; g.fillRect(sx - 1.4, sy - h, 2.8, h);
        }
        g.beginPath(); g.arc(sx, sy, 2.6 * s + 1.2, 0, 7);
        if (r.sure) { g.fillStyle = '#fff'; g.fill(); } else { g.strokeStyle = '#fff'; g.lineWidth = 1.2; g.stroke(); }   // not confirmed: a hollow core, never a solid light
      }
      if (r.recent && r.status !== 'fragile') {
        if (FIELD) halo(g, sx, sy, s, r, t, still);   // item 1: a soft breathing ring of light with a thin beam fading upward
        else {
        g.beginPath(); g.arc(sx, sy, 10 * s + 6, 0, 7); g.strokeStyle = rgba(COL.live, .9); g.lineWidth = 1.6; g.stroke();
        const bm = g.createLinearGradient(0, sy - 220 * s, 0, sy); bm.addColorStop(0, rgba(COL.live, 0)); bm.addColorStop(1, rgba(COL.live, .55)); g.fillStyle = bm; g.fillRect(sx - 3, sy - 220 * s, 6, 220 * s);
        }
      }
      g.restore();
      if (r.id === selected || r.id === hovered || (kbOn && r.id === foc)) {
        g.save(); g.strokeStyle = '#FFFFFF'; g.lineWidth = 2; g.shadowColor = '#fff'; g.shadowBlur = 12; g.beginPath(); g.arc(sx, sy, 15 * s + 8, 0, 7); g.stroke();
        if (r.id === selected) { g.globalAlpha = .45; g.beginPath(); g.arc(sx, sy, 24 * s + 12, 0, 7); g.stroke(); }
        g.restore();
      }
    }
    const inet = list.filter((r) => r.inet);
    inet.forEach((r, i) => {                               // a path from the internet: only for a device the feed lists as internet-facing
      const [x, z] = moving() ? at(r, performance.now()) : [r.x, r.z], [sx, gy, s] = prj(x, z), sy = gy - r.lift * s; if (!(s > 0)) return;
      const mx = (sky[0] + sx) / 2 + (i - (inet.length - 1) / 2) * 60, my = Math.min(sky[1], sy) - 40;
      g.save(); g.globalAlpha = dim(r) ? .16 : !selected || selected === r.id ? 1 : .4; g.strokeStyle = rgba(COL.inet, .95); g.lineWidth = selected === r.id ? 3.2 : 2; g.shadowColor = COL.inet; g.shadowBlur = 16;
      g.beginPath(); g.moveTo(sky[0], sky[1]); g.quadraticCurveTo(mx, my, sx, sy); g.stroke(); g.restore();
    });
    if (inet.length || opt.plane) { g.save(); if (!inet.length) g.globalAlpha = .55; g.beginPath(); g.arc(sky[0], sky[1], 7, 0, 7); g.fillStyle = COL.inet; g.shadowColor = COL.inet; g.shadowBlur = 24; g.fill(); g.restore(); }
    const fg = g.createLinearGradient(0, 640, 0, H0); fg.addColorStop(0, 'rgba(4,6,13,0)'); fg.addColorStop(1, 'rgba(4,6,13,.85)'); g.fillStyle = fg; g.fillRect(-W0, 640, W0 * 3, H0 - 640 + 200);
  }

  // ---------- the words on the scene: district labels, the internet, the map's name tags; the 2D twin ----------
  function labCounts(devs, c) {      // a name block's count line: its words (to measure) and the not-confirmed count
    const crit = devs.filter((v) => M.deviceMark(v).level === 'critical').length, unsure = devs.filter((v) => { const mk = M.deviceMark(v); return M.LEVELS.includes(mk.level) && !mk.sure; }).length;
    return { unsure, text: `${fmt(c)} ${M.pl(c, 'device', 'devices')}${crit ? `, ${fmt(crit)} critical` : ''}${unsure ? ` · ${fmt(unsure)} not confirmed` : ''}` };
  }
  function labels() {
    let html = dists.map((d) => {
      // Live: over the district's middle; the map: just behind its back edge, so a near row's names stay under the row behind it
      if (V && !(prj(d.cx, d.cz)[2] > 0)) return '';         // a turned view: a district behind the eye has no name on screen
      const rim = () => { const ys = (d.poly && FIELD ? d.poly.map(([gx, gz]) => prj(gx, gz)[1]) : [0, 1, 2, 3, 4, 5, 6, 7].map((k) => prj(d.cx + Math.cos(k * Math.PI / 4) * d.rx, d.cz + Math.sin(k * Math.PI / 4) * d.rz)[1])).filter(Number.isFinite);   // build 10: the nested field's own ring (its ground shape is not centred on cx, cz)
        return toHost(prj(d.cx, d.cz)[0], (ys.length ? Math.min(...ys) : prj(d.cx, d.cz)[1]) - 6); };   // a turned view: just over the district's top edge on screen, clear of its lights
      const [x, y] = d.pos && !V ? [d.lx, d.ly + (opt.tall ? 6 : 30 * sc)] : V || d.h ? rim() : opt.tall ? toHost(...prj(d.cx, d.cz + d.rz * .9)) : toHost(...prj(d.cx, d.cz - d.rz * .2, 80)), crit = d.n.devices.filter((v) => M.deviceMark(v).level === 'critical').length;
      const { unsure } = labCounts(d.n.devices, d.c);   // a level from a version match only: said as such (T07 review MUST-2)
      const name = d.n.name || (d.n.cidr ? 'Network' : d.n.label), nb = d.lines && !V ? d.lines.map(esc).join('<br>') : esc(name);   // frame C: a name wider than its ring on two lines
      let under = '', inY = null;
      if (FIELD && d.poly && d.nin) {   // RING-B-30N: the name inside its ring, in the hole the orbits leave (scaled to it; short or the count alone when small; full name on hover)
        const ps = d.poly.map(([gx, gz]) => prj(gx, gz)).filter((p) => Number.isFinite(p[0]) && Number.isFinite(p[1])).map((p) => toHost(p[0], p[1]));
        if (!ps.length) return '';
        const xs = ps.map((p) => p[0]), ys = ps.map((p) => p[1]), [cx, cy] = toHost(...prj(d.cx, d.cz)), hw = (Math.max(...xs) - Math.min(...xs)) / 2, hh = (Math.max(...ys) - Math.min(...ys)) / 2;
        const one = d.c === 1, fw = one ? 1.5 * hw : 2 * d.hf * hw, fh = one ? .8 * hh : 2 * d.hf * hh, top = one ? cy + .5 * hh : cy;   // one device: under its dot, in the ring's lower half
        const lk = /^Likely /.test(name), bare = lk ? name.slice(7) : name, short = bare.length <= 14 ? bare : `${bare.slice(0, 15).replace(/\s+\S*$/, '') || bare.slice(0, 13)}…`, cnt = `${fmt(d.c)} ${M.pl(d.c, 'device', 'devices')}`;
        const tiers = [`<b>${esc(name)}</b><div>${cnt}${crit ? `, <span class="crit">${fmt(crit)} critical</span>` : ''}</div>`, `<b class="one">${esc(name)}</b> <i>${fmt(d.c)}</i>`, `<b class="one${lk ? ' lk' : ''}">${esc(short)}</b> <i>${fmt(d.c)}</i>`, `<b>${fmt(d.c)}</b>`];   // short: a likely group's guess alone, in italics   // two lines; one line; short; the count
        return `<div class="at-lab at-in" data-z="${d.cz | 0}" data-fw="${fw.toFixed(1)}" data-fh="${fh.toFixed(1)}" data-sw="${(one ? 1.5 * hw : 1.6 * hw).toFixed(1)}" title="${esc(`${name}: ${cnt}`)}" style="left:${cx.toFixed(1)}px;top:${top.toFixed(1)}px">${tiers.map((t, i) => `<span class="at-t" data-t="${i}">${t}</span>`).join('')}</div>`;
      }
      if (V && FIELD && d.poly && d.solo) {   // pen (b10 mid-1920 top): one group: its name just inside its ring's top, the subnet alone on the network ring's line
        const ys = d.poly.map(([gx, gz]) => prj(gx, gz)[1]).filter(Number.isFinite);
        const yo = ys.length ? soloNameY(toHost(0, Math.min(...ys))[1], toHost(0, Math.max(...ys))[1]) : null;
        if (yo != null) inY = yo + (opt.tall ? 6 : 30 * sc);   // a tiny ring (one device, Low's squashed ring under ~90 px): the old spot over it
      } else if (V && FIELD && d.poly) {   // build 10: a turned view's name may go just under its ring when the spot over it covers another group's ring (unclash)
        const ps = d.poly.map(([gx, gz]) => prj(gx, gz)).filter((p) => Number.isFinite(p[1]));
        if (ps.length) under = ` data-i="${d.i}" data-under="${(toHost(0, Math.max(...ps.map((p) => p[1])))[1] + 4).toFixed(1)}"`;
      }
      return `<div class="at-lab" data-z="${d.cz | 0}"${under}${inY != null ? ' data-in="1"' : ''} style="left:${x.toFixed(1)}px;top:${((inY ?? y) - (opt.tall ? 6 : 30 * sc)).toFixed(1)}px"><b>${nb}</b>${d.n.cidr && !d.inNet ? `<span class="mono">${esc(d.n.cidr)}</span>` : ''}<div>${fmt(d.c)} ${M.pl(d.c, 'device', 'devices')}${crit ? `, <span class="crit">${fmt(crit)} critical</span>` : ''}${unsure ? ` · ${fmt(unsure)} not confirmed` : ''}</div></div>`;
    }).join('') + netRings.map((n) => {                     // frame C: each network's subnet on its ring's top line, as seen (turned or not)
      let [x, y] = [n.lx, n.ly], alt = '';
      if (V) {
        const ps = n.poly.map(([gx, gz]) => prj(gx, gz)).filter((p) => Number.isFinite(p[0]) && Number.isFinite(p[1])); if (!ps.length) return '';
        const hs = ps.map((p) => toHost(p[0], Math.max(p[1], V.hz + 18 / sc))), my = hs.reduce((a, p) => a + p[1], 0) / hs.length;   // review SHOULD 4: turned, still under the horizon
        const up = hs.filter((p) => p[1] <= my).sort((a, b) => a[1] - b[1]); [x, y] = up[0] || hs[0];
        alt = ` data-alt="${up.filter((_, i) => i % 3 === 0).map((p) => `${p[0].toFixed(0)},${p[1].toFixed(0)}`).join(' ')}"`;   // build 10: the ring's top half, highest first: unclash slides the subnet along it, off the group names
      }
      return `<div class="at-lab at-net"${alt} style="left:${x.toFixed(1)}px;top:${y.toFixed(1)}px"><b>${esc(n.cidr || 'Network')}</b><span>${esc(n.sub)}</span></div>`;
    }).join('') + dists.filter((d) => d.h).map((d) => d.h.gs.map((h) => {    // opt.hoods: each pool's type and count, just in front of it
      const [cx, cz, r] = hoodAt(d, h), m = prj(cx, cz); if (!(m[2] > 0)) return '';
      const ys = [0, 1, 2, 3, 4, 5, 6, 7].map((k) => prj(cx + Math.cos(k * Math.PI / 4) * r, cz + Math.sin(k * Math.PI / 4) * r * HZ)[1]).filter(Number.isFinite);
      const [x, y] = toHost(m[0], (ys.length ? Math.max(...ys) : m[1]) + 4);   // under the pool as seen, turned or not
      return `<div class="at-hood" style="left:${x.toFixed(1)}px;top:${y.toFixed(1)}px">${esc(h.label)}<span class="mono">${fmt(h.list.length)}</span></div>`;
    }).join('')).join('');
    const nInet = [...recs.values()].filter((r) => r.inet).length;
    // opt.plane: always at the top; no line and the plain reason while the feed lists no internet-facing device (Swayam 17:23 ONE-MAP)
    // the words under it are the page's (opt.inetWord: never a 0, inbound needs an outside scan; pages/inetcard.js inetWord)
    // the plane's dot always has its words, an empty plane too (click-through 29 Nov: a lone gold dot said nothing)
    if (nInet || opt.plane) { const [x, y0] = toHost(sky[0], sky[1] - 12), y = Math.max(y0, 46), w = opt.inetWord ? opt.inetWord(nInet) : 'open to the internet: not checked yet (no outside scan)'; html += `<div class="at-lab inet" style="left:${x.toFixed(1)}px;top:${y.toFixed(1)}px"><b>The internet</b><span>${esc(w)}</span></div>`; }
    const tagIds = opt.tags ? opt.tags() : FIELD ? worstTags([...recs.values()], 8) : [];   // Live (finish pass item 4): the worst devices' names
    for (const id of tagIds) {
      const r = recs.get(id); if (!r) continue;
      const [x, y] = hostPos(r);
      html += `<div class="at-tag${id === selected ? ' on' : ''}${dim(r) ? ' dim' : ''}" style="left:${x.toFixed(1)}px;top:${(y + 12).toFixed(1)}px">${esc(FIELD ? `${r.name} · ${levelText(r).toLowerCase()}` : r.name)}</div>`;
    }
    if (labs.dataset.h !== html) { set(labs, html); unclash(); }
  }
  function unclash() {
    // a district's name block never sits on a nearer one's (the nearer stays put); on the map (opt.tall) it also keeps off every
    // light and name tag: it climbs clear of them, at most 120 px; if no spot that high is clear, it takes the lowest spot clear of
    // the other names (only a light or a tag can lose then). Live keeps its names over the districts' middles, as its frame does.
    const box = (x, y, w, h) => ({ x, y, w, h });
    const dots = !opt.tall && !opt.plane ? [] : [...recs.values()].map((r) => { const [x, y] = hostPos(r), k = r.id === selected ? 30 : r.lit ? 11 : 5; return box(x - k, y - k, 2 * k, 2 * k); })
      .concat([...labs.querySelectorAll('.at-tag')].map((e) => box(parseFloat(e.style.left) - e.offsetWidth / 2, parseFloat(e.style.top), e.offsetWidth, e.offsetHeight)));
    const hit = (a, list, m) => list.find((p) => a.x < p.x + p.w + m && p.x < a.x + a.w + m && a.y < p.y + p.h + m / 2 && p.y < a.y + a.h + m / 2);
    const els = [...labs.querySelectorAll('.at-lab[data-z]')].sort((a, b) => a.dataset.z - b.dataset.z), placed = [];
    // the plane (phone shots, build 4): a group's name never writes over The internet's words; they are placed first
    const sky = opt.plane && labs.querySelector('.at-lab.inet');
    if (sky) { const w = sky.offsetWidth, h = sky.offsetHeight; placed.push(box(parseFloat(sky.style.left) - w / 2, parseFloat(sky.style.top) - h, w, h)); }
    const nets = [...labs.querySelectorAll('.at-lab.at-net')], netBox = (e) => box(parseFloat(e.style.left) - e.offsetWidth / 2, parseFloat(e.style.top) - e.offsetHeight / 2, e.offsetWidth, e.offsetHeight);
    for (const e of nets) if (!e.dataset.alt) placed.push(netBox(e));   // frame C: centred on its ring; turned (data-alt): placed after the group names
    const keep = opt.keep?.() || [];
    const rbox = V && FIELD ? dists.map((d) => { if (!d.poly) return null; const ps = d.poly.map(([gx, gz]) => prj(gx, gz)).filter((p) => Number.isFinite(p[0]) && Number.isFinite(p[1])).map((p) => toHost(p[0], p[1]));
      if (!ps.length) return null; const xs = ps.map((p) => p[0]), ys = ps.map((p) => p[1]); return box(Math.min(...xs), Math.min(...ys), Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys)); }) : [];
    const hostPoly = (P) => { const out = []; for (let i = 0; i < P.length; i++) for (let t = 0; t < 3; t++) { const a = P[i], b = P[(i + 1) % P.length], p = prj(a[0] + (b[0] - a[0]) * t / 3, a[1] + (b[1] - a[1]) * t / 3); if (Number.isFinite(p[0]) && Number.isFinite(p[1])) out.push(toHost(p[0], p[1])); } return out; };
    const rpoly = V && FIELD ? dists.map((d) => (d.poly ? hostPoly(d.poly) : null)) : [], npoly = V && FIELD ? netRings.map((n) => hostPoly(n.poly)) : [];   // the lines as seen, dense enough for a name box
    const lineHits = (me) => { const ls = rpoly.filter((P, i) => P && i !== me).concat(npoly); return (b) => ls.reduce((t, P) => t + P.filter(([px, py]) => px > b.x - 3 && px < b.x + b.w + 3 && py > b.y - 2 && py < b.y + b.h + 2).length, 0); };
    for (const e of els) {
      if (e.dataset.fw) {   // RING-B-30N: inside its ring: the fullest tier that fits the hole at 62% size or more (short: 55%), else the count; never moved
        const fh = +e.dataset.fh, ts = [...e.querySelectorAll('.at-t')]; let k = 1, pick = ts.length - 1;
        for (let i = 0; i < ts.length; i++) {
          ts.forEach((t, j) => { t.style.display = j === i ? '' : 'none'; });
          const fw = i >= 2 ? +e.dataset.sw : +e.dataset.fw;   // the short line may run across the inner orbit (a small ring's hole is too narrow for a word)
          const w = e.offsetWidth, h = e.offsetHeight, kk = fw > 0 && fh > 0 ? (i >= 2 ? Math.min(fw / w, fh / h) : 1 / Math.hypot(w / fw, h / fh)) : 0;
          if (kk >= (i ? .55 : .62) || i === ts.length - 1) { pick = i; k = Math.min(i ? .78 : 1, Math.max(.5, kk)); break; }   // a cut name never larger than a full one
        }
        ts.forEach((t, j) => { t.style.display = j === pick ? '' : 'none'; });
        e.classList.toggle('cut', pick > 1); e.style.transform = `translate(-50%, -50%) scale(${k.toFixed(3)})`;
        const w = e.offsetWidth * k, h = e.offsetHeight * k, x = parseFloat(e.style.left) - w / 2, y = parseFloat(e.style.top) - h / 2; placed.push(box(x, y, w, h));
        for (const t of labs.querySelectorAll('.at-tag')) {   // a worst device's tag under its light would cover this name: it goes over the light instead
          const tw = t.offsetWidth, th = t.offsetHeight, tx = parseFloat(t.style.left) - tw / 2, ty = parseFloat(t.style.top);
          if (hit(box(tx, ty, tw, th), [box(x, y, w, h)], 2)) t.style.top = `${(ty - 24 - th).toFixed(1)}px`;
        }
        continue;
      }
      let w = e.offsetWidth, h = e.offsetHeight, y0 = parseFloat(e.style.top) - h, lines = null;
      if (e.dataset.under) {   // ring pack: over its ring unless that spot is on another ring's line and the spot under it is clear of every line (the network's too)
        // over its ring, else under it, at full size, then smaller (a turned view frames the rings smaller than the names' room at Overview):
        // the first spot whose name block crosses no line; none: the fewest crossings, the biggest name on a tie (pen 30 Nov: never on the outline)
        const cx = parseFloat(e.style.left), yu = parseFloat(e.dataset.under), w0 = w, h0 = h; lines = lineHits(+e.dataset.i);
        let pick = null;
        for (const k of [1, .85, .72]) for (const bot of [y0 + h0, yu + h0 * k]) {
          const b = box(cx - w0 * k / 2, bot - h0 * k, w0 * k, h0 * k), n = lines(b);
          if (!pick || n < pick.n) pick = { n, k, b };
          if (!n) break;
        }
        if (pick.n) for (const k of [1, .85, .72]) for (const bot of [y0 + h0, yu + h0 * k]) { const b = box(cx - w0 * k / 2, bot - h0 * k, w0 * k, h0 * k); if (lines(b) === pick.n) { pick = { n: pick.n, k, b }; break; } }
        w = pick.b.w; h = pick.b.h; y0 = pick.b.y;
        e.style.top = `${(y0 + h).toFixed(1)}px`; e.style.transform = pick.k < 1 ? `translate(-50%, -100%) scale(${pick.k})` : ''; e.style.transformOrigin = pick.k < 1 ? '50% 100%' : '';
      }
      let x = Math.min(Math.max(parseFloat(e.style.left) - w / 2, 8), W - 8 - w);   // a name stays on the host and beside the cards
      for (const c of keep) if (y0 < c.b) { if (c.l + c.r < W) x = Math.max(x, c.r + 8); else x = Math.min(x, c.l - 8 - w); }
      e.style.left = `${(x + w / 2).toFixed(1)}px`;
      let y = y0, fall = null;
      for (let k = 0; k < 40; k++) {
        const lab = hit(box(x, y, w, h), placed, 8);
        if (lab) { y = lab.y - h - 4; continue; }
        if (fall == null) fall = y;
        const dot = hit(box(x, y, w, h), dots, 2);   // build 10 review: a lone group's name inside its ring still steps off a light
        if (!dot) break;
        if (lines && lines(box(x, dot.y - h - 3, w, h)) > lines(box(x, y, w, h))) break;   // ring pack: never off a light onto a ring's line
        y = dot.y - h - 3;
      }
      if (y0 - y > (FIELD ? 40 : 120) || hit(box(x, y, w, h), placed, 8)) y = fall ?? y;   // build 10: a nested name stays by its own ring (a light or a tag may lose)
      e.style.top = `${(y + h).toFixed(1)}px`; placed.push(box(x, y, w, h));
    }
    for (const e of nets) {   // build 10: a turned view's subnet: the highest spot on its ring's top half clear of the names, else the highest
      if (!e.dataset.alt) continue;
      const w = e.offsetWidth, h = e.offsetHeight, sp = e.dataset.alt.split(' ').map((q) => q.split(',').map(Number)).filter(([x]) => x - w / 2 >= (freeR?.l ?? 8) && x + w / 2 <= (freeR?.r ?? W - 8));
      const clr = (list, m) => ([x, y]) => !hit(box(x - w / 2, y - h / 2, w, h), list, m), spot = sp.find((p) => clr(placed, 8)(p) && clr(rbox.filter(Boolean), 2)(p)) || sp.find(clr(placed, 8));   // clear of the group rings too when it can
      if (spot) { e.style.left = `${spot[0]}px`; e.style.top = `${spot[1]}px`; }
      else {   // nowhere on the ring is clear: it rises just over what it would cover (at most 3 steps)
        let y = parseFloat(e.style.top); const x = parseFloat(e.style.left);
        for (let k = 0; k < 3; k++) { const b = hit(box(x - w / 2, y - h / 2, w, h), placed, 4); if (!b) break; y = b.y - h / 2 - 4; }
        e.style.top = `${y.toFixed(1)}px`;
      }
      placed.push(netBox(e));
    }
    if (opt.floor && placed.length) {                       // a name pushed off the top: paint once more, so the fit can bring the scene down
      const t = Math.min(...placed.map((p) => p.y)), was = labTop; labTop = t - oy;
      if (t < 4 && (was == null || Math.abs(was - labTop) > 2)) schedule();
    }
    // opt.hoods: a pool's name never covers a network's name or a nearer pool's name: the nearer is kept, the other left out (final read NIT 1)
    const took = placed.slice();
    for (const e of [...labs.querySelectorAll('.at-hood')].sort((a, b) => parseFloat(b.style.top) - parseFloat(a.style.top))) {
      const w = e.offsetWidth, h = e.offsetHeight, x = parseFloat(e.style.left) - w / 2, y = parseFloat(e.style.top);
      e.hidden = took.some((p) => x < p.x + p.w + 4 && p.x < x + w + 4 && y < p.y + p.h + 2 && p.y < y + h + 2);
      if (!e.hidden) took.push({ x, y, w, h });
    }
    // a name tag sits under its light; if that covers a name or an earlier tag it goes over the light, then to its right, then to
    // its left; if every spot clashes it stays under the light (on top). The cards on the scene (opt.keep: the map's find and key
    // cards, Live's step card) are keep-out boxes too, as they are for the names (pen 29 Nov: a tag half under the find card at 1366)
    const cardBoxes = keep.map((c) => box(c.l, -1e4, c.r - c.l, c.b + 1e4));
    const clash = (x, y, w, h) => placed.concat(cardBoxes).find((p) => x < p.x + p.w + 4 && p.x < x + w + 4 && y < p.y + p.h + 2 && p.y < y + h + 2);
    for (const e of labs.querySelectorAll('.at-tag')) {
      const w = e.offsetWidth, h = e.offsetHeight, cx = parseFloat(e.style.left), below = parseFloat(e.style.top), mid = below - 12 - h / 2;
      const spots = [[cx - w / 2, below], [cx - w / 2, below - 12 - 24 - h], [cx + 16, mid], [cx - 16 - w, mid]];
      const [x, y] = spots.find(([sx, sy]) => !clash(sx, sy, w, h)) || spots[0];
      e.style.left = `${(x + w / 2).toFixed(1)}px`; e.style.top = `${y.toFixed(1)}px`; placed.push({ x, y, w, h });
    }
  }
  function twinSVG(named = false) {                      // named: the map's large 2D view writes each district's name over it
    // opt.plane: the plane as the frame's view lays it out, flattened (host px; down = nearer), so the twin reads as the scene does
    const F = opt.plane ? (x, z) => { const p = prj0(x, z); return [ox + p[0] * sc, oy + p[1] * sc]; } : (x, z) => [x, z];
    let x0 = opt.plane ? Math.min(...dists.map((d) => d.xl)) : Math.min(...dists.map((d) => d.cx - d.rx)), x1 = opt.plane ? Math.max(...dists.map((d) => d.xr)) : Math.max(...dists.map((d) => d.cx + d.rx));
    let z0 = opt.plane ? Math.min(...dists.map((d) => d.top)) - 20 : Math.min(...dists.map((d) => d.cz - d.rz)), z1 = opt.plane ? Math.max(...dists.map((d) => d.bot)) + 20 : Math.max(...dists.map((d) => d.cz + d.rz));
    // NEXT 226: the progress ellipse round the devices (drawn only when there is no network ring to light) is built here, before
    // the fit, so the twin fits the ring it draws and never cuts it at the panel edge
    const rb = opt.plane && ringF != null && !(FIELD && netRings.length) ? ringBox() : null,
      ringPts = rb ? Array.from({ length: 48 }, (_, i) => { const a = i / 48 * Math.PI * 2; return [rb.cx + Math.cos(a) * rb.A * ringF, rb.cz + Math.sin(a) * rb.B * ringF]; }) : [];
    // Live and the map (finish pass item 6; frame C): the twin fits the network rings (else the devices and that ring), 30 px round them
    const fit = FIELD && recs.size;
    if (fit) {
      const fp = (netRings.length ? netRings.flatMap((n) => n.poly.map(([x, z]) => ({ x, z }))) : [...recs.values(), ...ringPts.map(([x, z]) => ({ x, z }))]).map((r) => F(r.x, r.z)).filter((p) => Number.isFinite(p[0]) && Number.isFinite(p[1]));
      if (fp.length) { x0 = Math.min(...fp.map((p) => p[0])) - 30; x1 = Math.max(...fp.map((p) => p[0])) + 30; z0 = Math.min(...fp.map((p) => p[1])) - 24; z1 = Math.max(...fp.map((p) => p[1])) + 24; }
    } else {
      for (const [x, z] of ringPts.map(([x, z]) => F(x, z))) if (Number.isFinite(x) && Number.isFinite(z)) { x0 = Math.min(x0, x - 8); x1 = Math.max(x1, x + 8); z0 = Math.min(z0, z - 8); z1 = Math.max(z1, z + 8); }
    }
    const k = Number.isFinite(x1 - x0) && Number.isFinite(z1 - z0) ? Math.min(240 / Math.max(1, x1 - x0), 124 / Math.max(1, z1 - z0)) : 1, dx = (268 - (x1 - x0) * k) / 2, dz = 14 + (130 - (z1 - z0) * k) / 2;   // ui-3's hunt: clamped
    const X0 = (x) => (dx + (x - x0) * k).toFixed(1), Y0 = (z) => (dz + (z - z0) * k).toFixed(1), isLive = feed.state.phase.live;
    const PX = (x, z) => X0(F(x, z)[0]), PY = (x, z) => Y0(F(x, z)[1]), X = (x) => X0(x), Y = (z) => Y0(z);
    const rings = opt.plane && FIELD && netRings.length ? (ringF != null ? progArcs().map((p) => `<polyline points="${p.map(([x, z]) => `${PX(x, z)},${PY(x, z)}`).join(' ')}" fill="none" stroke="var(--d3-live)" stroke-width="1.5"/>`).join('') : '')
      : opt.plane ? (rb ? `<polygon points="${ringPts.map(([x, z]) => `${PX(x, z)},${PY(x, z)}`).join(' ')}" fill="none" stroke="var(--d3-live)" stroke-width="1.5"/>` : '') : dists.map((d) => `<ellipse cx="${X(d.cx)}" cy="${Y(d.cz)}" rx="${(d.rx * k).toFixed(1)}" ry="${(d.rz * k).toFixed(1)}" fill="none" stroke="${isLive ? 'var(--d3-live)' : 'var(--rule)'}" stroke-width="${isLive ? 1.5 : 1}"/>`).join('');
    const dots = [...recs.values()].map((r) => {
      const cx = PX(r.x, r.z), cy = PY(r.x, r.z), op = dim(r) ? ' opacity=".2"' : '';
      if (!Number.isFinite(Number(cx)) || !Number.isFinite(Number(cy))) return '';   // a dot with no real place (a tiny first paint) is left out
      let m = r.status === 'fragile' ? (FIELD ? `<circle cx="${cx}" cy="${cy}" r="1.3" fill="${lc(r)}" opacity="${dim(r) ? .2 : .7}"/>` : '') + `<circle cx="${cx}" cy="${cy}" r="2" fill="none" stroke="${COL.fragile}" stroke-width=".9" stroke-dasharray="1.4 1.2"${op}/>`
        : !r.lit ? (r.status === 'not-checked' ? `<circle cx="${cx}" cy="${cy}" r="2" fill="none" stroke="${COL.wait}" stroke-width=".9"${op}/>` : `<circle cx="${cx}" cy="${cy}" r="1.7" fill="${COL.waitDim}"${op}/>`)
          : r.sure ? `<circle cx="${cx}" cy="${cy}" r="2.1" fill="${lc(r)}"${op}/>` : `<circle cx="${cx}" cy="${cy}" r="1.9" fill="none" stroke="${lc(r)}" stroke-width="1"${op}/>`;
      if (r.recent && r.status !== 'fragile') m += `<circle cx="${cx}" cy="${cy}" r="4.2" fill="none" stroke="var(--d3-live)" stroke-width="1"/>`;
      if (r.id === selected) m += `<circle cx="${cx}" cy="${cy}" r="5.5" fill="none" stroke="var(--ink)" stroke-width="1.5"/>`;
      // NEXT 169 K6: on the map's flat view (named) each device is a key stop: Enter or Space picks it (pages/map.js)
      const key = named ? ` tabindex="0" role="button" aria-label="${esc(`${r.name}, ${levelText(r).toLowerCase()}`)}"` : '';
      return `<g data-id="${esc(r.id)}"${key}>${m}<circle class="tw-hit" cx="${cx}" cy="${cy}" r="4" fill="transparent"/></g>`;
    }).join('');
    // frame C: each network's ring and its groups' rings, as the scene draws them, in the same order
    const pg = (pts) => pts.map(([x, z]) => `${PX(x, z)},${PY(x, z)}`).join(' ');
    const zones = FIELD ? [...netRings.map((n) => `<polygon points="${pg(n.poly)}" fill="rgba(111,243,224,.04)" stroke="var(--d3-live)" stroke-opacity=".7" stroke-width="1"/>`),
      ...dists.map((d) => `<polygon points="${pg(d.poly)}" fill="rgba(111,243,224,.05)" stroke="var(--d3-live)" stroke-opacity=".45" stroke-width=".8"/>`)].join('') : '';
    const inet = [...recs.values()].filter((r) => r.inet);
    const arcs = inet.length ? inet.map((r) => `<line x1="258" y1="4" x2="${PX(r.x, r.z)}" y2="${PY(r.x, r.z)}" stroke="var(--d3-inet)" stroke-width="${r.id === selected ? 1.6 : .9}" stroke-dasharray="3 2"/>`).join('') + '<circle cx="258" cy="4" r="3" fill="var(--d3-inet)"/>' : '';
    // NEXT 177: each name block at the first spot that clashes with no name placed before it (scene.js nameSpots)
    const nameOf = (d) => d.n.name || (d.n.cidr ? 'Network' : d.n.label), subOf = (d) => `${d.n.cidr ? `${d.n.cidr} · ` : ''}${fmt(d.c)} ${M.pl(d.c, 'device', 'devices')}`;
    const nameW = (d) => Math.max(nameOf(d).length * 2.6, subOf(d).length * 1.85);   // 4.6 display and 3 mono glyphs, a little wide
    const nx = (d) => (opt.plane ? X(d.lx) : X(d.cx)), box = (d) => (opt.plane ? [Number(Y(d.top)), Number(Y(d.bot))] : [Number(Y(d.cz - d.rz)), Number(Y(d.cz + d.rz))]);
    const spots = named ? nameSpots(dists.map((d) => ({ x: Number(nx(d)), top: Math.min(...box(d)), bottom: Math.max(...box(d)), w: nameW(d) }))) : [];
    const names = named ? dists.map((d, i) => `<text x="${nx(d)}" y="${spots[i].toFixed(1)}" text-anchor="middle" font-size="4.6" fill="var(--ink)" font-family="var(--d3-disp)">${esc(nameOf(d))}<tspan x="${nx(d)}" dy="4" fill="var(--steel)" font-family="var(--d3-mono)" font-size="3">${esc(subOf(d))}</tspan></text>`).join('') : '';
    return `<svg viewBox="0 0 268 150" role="${named ? 'group' : 'img'}" aria-label="Top-down view of the same ${fmt(recs.size)} ${M.pl(recs.size, 'device', 'devices')}">${arcs}${zones}${rings}${dots}${names}</svg>`;
  }
  function twin() {
    if (!opt.twin) return;
    if (!recs.size) {
      const s = feed.state, ended = !s.phase.live && s.run.state !== 'idle';
      // review 11c80e31 MUST-1: the feed reads the run over while a Stop is still out (for good when it fails), and before the first
      // slot read nothing is known (NEXT 164): the twin says "yet", never the final "No devices found.", as Live's card and the map
      const held = Boolean(ctx.stopFailed?.() || ctx.stopping?.()) || (typeof ctx.slotRead === 'function' && !ctx.slotRead());
      set(opt.twin, `<p class="at-twin-none">${!ended ? 'No devices to show yet.' : M.totals(s).devices == null ? (held ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : held ? 'No devices to show yet.' : 'No devices found.'}</p>`);
      return;
    }
    set(opt.twin, twinSVG());
  }

  // ---------- one repaint, at most every 250 ms ----------
  // raf: the frame of a full render; marksRaf: a paint-only frame (hover, keys, a pick). A render cancels a waiting paint-only frame,
  // and schedule() never waits on one, so a feed update that lands beside a hover is never lost (T07 review SHOULD-1)
  let lastPaint = 0, pending = 0, raf = 0, marksRaf = 0;
  function render() { pending = 0; raf = 0; cancelAnimationFrame(marksRaf); marksRaf = 0; lastPaint = performance.now(); measureHost(); sync(); paint(); labels(); twin(); opt.after?.(); wake(); }
  function schedule() {
    if (pending || raf) return;
    const wait = Math.max(0, MIN_PAINT_MS - (performance.now() - lastPaint));
    pending = setTimeout(() => { pending = 0; raf = requestAnimationFrame(render); }, wait);
  }
  const repaintMarks = () => { if (!raf && !pending && !marksRaf) marksRaf = requestAnimationFrame(() => { marksRaf = 0; paint(); if (opt.tags) labels(); }); };

  // ---------- Live's idle motion (opt.alive): paint only, at most 24 frames a second; it stops itself when the stage ends ----------
  const rm = window.matchMedia?.('(prefers-reduced-motion: reduce)');
  const moving = () => Boolean(opt.alive?.()) && !rm?.matches && !document.hidden && Boolean(feed.state?.phase?.live) && dists.length > 0;   // nothing drawn: nothing moves
  let aliveRaf = 0, aliveLast = 0, frameMs = 0, paintAvg = 0;
  const due = (now, last) => now - last >= frameMs - 4;     // 4 ms slack: a refresh that lands a little early still counts
  function wake() { if (!aliveRaf && moving()) aliveRaf = requestAnimationFrame(alive); calmWake(); }
  // Live, finish pass item 5: after the scan a slow paint loop (CALM_MS, 10 a second) while a critical device is on the scene; never
  // hidden, never with reduced motion, never beside the live loop; it stops itself
  const calmOn = () => FIELD && !feed.state?.phase?.live && !rm?.matches && !document.hidden && [...recs.values()].some((r) => r.lit && r.level === 'critical');
  let calmRaf = 0, calmLast = 0;
  function calmWake() { if (!calmRaf && calmOn()) calmRaf = requestAnimationFrame(calmTick); }
  function calmTick(now) {
    calmRaf = 0;
    if (!calmOn() || moving()) return;
    if (now - calmLast >= CALM_MS && !camRaf) { calmLast = now; paintOnce(); }   // review NIT 1: paintOnce, so the calm paints never set the live loop's frame rate
    calmRaf = requestAnimationFrame(calmTick);
  }
  function alive(now) {
    aliveRaf = 0;
    if (!moving()) { paint(); return; }                      // the last frame is the still one, at once (final read SAFETY NIT)
    // a moving camera paints its own frames (look(), 30 a second): the idle loop adds none then, so all frames stay at most 30 a second
    if (due(now, aliveLast) && !camRaf) { aliveLast = now; paint(); }
    aliveRaf = requestAnimationFrame(alive);
  }
  const onVis = () => { if (!document.hidden) wake(); };
  document.addEventListener('visibilitychange', onVis);

  // ---------- the camera's hands (opt.camera): drag turns, shift-drag moves, the wheel or a pinch zooms; a drag is never a click ----------
  let camRaf = 0, twRaf = 0, skipClick = false, drag = null, pinch0 = 0;
  const pts = new Map();
  let camLast = 0;
  // build 10 (Swayam 23:54 "top down doesnt cover it properly"): on the nested field a turned view (Low, Top-down) is framed so the
  // whole network ring and its subnet sit in the free scene (between the side cards, under the subnet's room, over the foot), as home is;
  // the frame follows the ring while the view is held (devices still arriving)
  let fitFor = {};
  const sameCam = (a, b) => ['yaw', 'tilt', 'k', 'px', 'pz'].every((q) => Math.abs((a[q] || 0) - (b[q] || 0)) < 1e-3);
  function fitView(v) {
    if (!FIELD || !netRings.length || !freeR) return { yaw: v.yaw, tilt: v.tilt, k: v.k, px: 0, pz: 0 };
    return fitCam(netRings.map((n) => n.poly), v, piv, { l: freeR.l, r: freeR.r, t: freeR.t + freeR.nh, b: freeR.b }, CAMK, { ox, oy, sc });
  }
  const viewName = () => Object.keys(fitFor).find((n) => sameCam(cam, fitFor[n])) || Object.keys(VW).find((n) => ['yaw', 'tilt', 'k'].every((q) => Math.abs(cam[q] - VW[n][q]) < 1e-3)) || null;
  function look() {                                          // a camera frame, at most 30 a second (CAM_MS); a change that comes sooner waits for the next one
    if (camRaf) return;
    const frame = (now) => { if (!due(now, camLast)) { camRaf = requestAnimationFrame(frame); return; } camRaf = 0; camLast = now; paint(); labels(); };
    camRaf = requestAnimationFrame(frame);
  }
  function setCam(c) {
    Object.assign(cam, c);
    cam.tilt = clamp(cam.tilt, TILT[0], TILT[1]); cam.k = clamp(cam.k, ZOOM[0], FIELD ? FIT_K : ZOOM[1]);   // build 10: the field's lifted ground reads smaller, so its eye may come closer (fixed cap, not the last fit)
    const far = Math.hypot(cam.px, cam.pz); if (far > PAN) { cam.px *= PAN / far; cam.pz *= PAN / far; }
    for (const q of ['yaw', 'tilt', 'px', 'pz']) if (Math.abs(cam[q]) < 1e-6) cam[q] = 0;
    if (Math.abs(cam.k - 1) < 1e-6) cam.k = 1;
    aim(); look(); opt.viewChanged?.(viewName());
  }
  function goTo(to) {                                        // a named view: eased over 450 ms (at once with reduced motion)
    cancelAnimationFrame(twRaf); twRaf = 0;
    const yaw0 = Math.atan2(Math.sin(cam.yaw), Math.cos(cam.yaw)), from = { ...cam, yaw: yaw0 }, t0 = performance.now(), ms = rm?.matches ? 0 : 450;
    const step = (now) => {
      const p = ms ? clamp((now - t0) / ms, 0, 1) : 1, e = p < .5 ? 2 * p * p : 1 - (2 - 2 * p) ** 2 / 2, c = {};
      for (const q of Object.keys(to)) c[q] = from[q] + (to[q] - from[q]) * e;
      setCam(p < 1 ? c : to); twRaf = p < 1 ? requestAnimationFrame(step) : 0;
    };
    step(t0);
  }
  const view = {
    go(name) { if (!opt.camera) return; if (FIELD && (name === 'low' || name === 'top')) { fitFor = { [name]: fitView(VW[name]) }; goTo(fitFor[name]); return; } fitFor = {}; goTo(name === 'reset' ? { ...VW.overview, px: 0, pz: 0 } : VW[name] || VW.overview); },
    zoom(f) { if (opt.camera) { cancelAnimationFrame(twRaf); setCam({ k: cam.k * f }); } },
    turn(da) { if (opt.camera) { cancelAnimationFrame(twRaf); setCam({ yaw: cam.yaw + da }); } },
    name: viewName,
  };
  function pan(dx, dy) {                                     // the ground follows the hand: right with a drag right, nearer with a drag down
    const m = 1.3 * cam.k, cy = Math.cos(cam.yaw), sy = Math.sin(cam.yaw);
    setCam({ px: cam.px - cy * dx * m + sy * dy * m, pz: cam.pz + sy * dx * m + cy * dy * m });
  }
  const spread = () => { const [a, b] = [...pts.values()]; return Math.hypot(a[0] - b[0], a[1] - b[1]) || 1; };
  const onDown = (e) => {
    skipClick = false;
    if (!opt.camera || e.button > 0) return;
    clearTimeout(hoverT);                                    // a hover waiting to show never lands on a drag
    pts.set(e.pointerId, [e.clientX, e.clientY]); cv.setPointerCapture?.(e.pointerId);
    if (pts.size === 1) drag = { x: e.clientX, y: e.clientY, moved: false }; else { pinch0 = spread(); if (drag) drag.moved = true; }
  };
  function onDrag(e) {                                       // true: the pointer is the camera's (no hover, no tooltip)
    const prev = pts.get(e.pointerId); if (!prev || !drag) return false;
    pts.set(e.pointerId, [e.clientX, e.clientY]);
    cancelAnimationFrame(twRaf); twRaf = 0;
    if (pts.size > 1) { const d = spread(); setCam({ k: cam.k * pinch0 / d }); pinch0 = d; return true; }
    if (!drag.moved && Math.hypot(e.clientX - drag.x, e.clientY - drag.y) < 5) return true;   // still a click
    if (!drag.moved) { drag.moved = true; hideTip(); if (hovered) { hovered = null; repaintMarks(); } }
    cv.style.cursor = 'grabbing';
    const dx = e.clientX - prev[0], dy = e.clientY - prev[1];
    if (e.shiftKey) pan(dx, dy); else setCam({ yaw: cam.yaw + dx * .006, tilt: cam.tilt + dy * .005 });
    return true;
  }
  const onUp = (e) => {
    if (!pts.delete(e.pointerId)) return;
    if (drag?.moved) skipClick = true;                        // the click that ends a drag picks nothing
    if (!pts.size) { drag = null; cv.style.cursor = 'grab'; } else pinch0 = pts.size > 1 ? spread() : 0;
  };
  // pen ruling 28 Nov: the page never traps the wheel. A plain wheel scrolls the page (Live shows its hint once); Ctrl or Cmd +
  // the wheel zooms (a trackpad pinch arrives as Ctrl + wheel)
  const onWheel = (e) => {
    if (!opt.camera) return;
    if (!e.ctrlKey && !e.metaKey) { opt.wheelHint?.(); return; }
    e.preventDefault(); cancelAnimationFrame(twRaf); twRaf = 0;
    setCam({ k: cam.k * Math.exp(clamp(e.deltaY * (e.deltaMode === 1 ? 16 : 1), -200, 200) * .0012) });
  };
  if (opt.camera) {
    cv.classList.add('cam'); cv.style.cursor = 'grab';
    cv.addEventListener('pointerdown', onDown); cv.addEventListener('pointerup', onUp); cv.addEventListener('pointercancel', onUp);
    cv.addEventListener('wheel', onWheel, { passive: false });
  }

  // ---------- pointer: the nearest light within reach is picked; a tooltip on hover ----------
  function hostPos(r) { const [x, gy, s] = prj(r.x, r.z); return toHost(x, gy - r.lift * s); }
  function nearest(clientX, clientY) {
    const rc = cv.getBoundingClientRect(), px = clientX - rc.left, py = clientY - rc.top;
    let best = null, bd = 16;
    for (const r of recs.values()) { const [x, y] = hostPos(r), d = Math.hypot(px - x, py - y); if (d < bd) { bd = d; best = r.id; } }
    return best;
  }
  const levelText = (r) => (r.status === 'fragile' ? 'Left alone on purpose' : !r.lit ? (r.status === 'not-checked' ? `Not checked for known vulnerabilities${r.nover ? `: ${r.nover}` : ''}` : 'Still being checked')
    : r.level === 'none' ? (r.v?.possible?.length ? 'Possible matches: check first' : 'Nothing found (we cannot see inside the device)') : `${M.LEVEL_LABEL[r.level]}${r.wordSure ? '' : ', not confirmed'}`);
  function showTip(id, cx, cy) {
    const r = recs.get(id); if (!r || !tip) return hideTip();
    const cls = M.CLASSES.find((c) => c.id === r.cls);
    tip.innerHTML = `<b>${esc(r.name)}</b><div class="mono">${esc(r.v.ip)}</div>
      <div class="r"><span>Type</span><span>${esc(cls ? cls.one : 'Device')}</span></div>
      <div class="r"><span>Worst</span><span>${esc(levelText(r))}</span></div>
      ${r.status === 'not-checked' ? `<div class="r"><span>Known vulnerabilities</span><span>${r.nover ? `not checked: ${r.nover}` : 'not checked'}</span></div>` : r.lit && r.status !== 'fragile' ? `<div class="r"><span>Known vulnerabilities</span><span class="mono">${fmt(r.cves)}</span></div>` : ''}
      ${r.kev ? `<div class="r"><span>Known exploited</span><span>Yes (CISA KEV)${r.kevWord ? `, ${esc(r.kevWord)}` : ''}</span></div>` : ''}`;
    tip.style.left = `${Math.min(cx + window.scrollX + 14, window.scrollX + innerWidth - 300)}px`;
    tip.style.top = `${cy + window.scrollY + 14}px`;
    tip.classList.add('on');
  }
  function hideTip() { if (tip?.classList.contains('on')) tip.classList.remove('on'); }
  let hoverT = 0;
  const onMove = (e) => {
    if (opt.camera && onDrag(e)) return;
    const id = nearest(e.clientX, e.clientY);
    cv.style.cursor = id ? 'pointer' : opt.camera ? 'grab' : 'default';
    clearTimeout(hoverT);
    if (id) { const cx = e.clientX, cy = e.clientY; hoverT = setTimeout(() => { if (id !== hovered) { hovered = id; repaintMarks(); } showTip(id, cx, cy); }, 90); }
    else { if (hovered) { hovered = null; repaintMarks(); } hideTip(); }
  };
  const onLeave = () => { clearTimeout(hoverT); if (hovered) { hovered = null; repaintMarks(); } hideTip(); };
  const onClick = (e) => { if (skipClick) { skipClick = false; return; } const id = nearest(e.clientX, e.clientY); if (id) { clearTimeout(hoverT); hideTip(); opt.pick(id); } };
  cv.addEventListener('pointermove', onMove); cv.addEventListener('pointerleave', onLeave); cv.addEventListener('click', onClick);

  // ---------- keyboard: Tab reaches the scene; Left/Right move inside a district, Up/Down to the next district; Enter picks ----------
  const where = (d) => (d.n.name ? `${d.n.name}${d.n.cidr ? `, ${d.n.cidr}` : ''}` : d.n.cidr ? `Network ${d.n.cidr}` : d.n.label);
  function say(id) {
    const r = recs.get(id); if (!r) { live.textContent = ''; return; }
    const ids = order.filter((x) => recs.get(x).d === r.d);
    live.textContent = `${r.name}, ${levelText(r).toLowerCase()}. ${where(r.d)}, ${ids.indexOf(id) + 1} of ${ids.length}. ${opt.enterWord}`;
  }
  function move(key) {
    if (!foc || !recs.has(foc)) return order[0] || null;
    const r = recs.get(foc), ids = order.filter((x) => recs.get(x).d === r.d), i = ids.indexOf(foc);
    if (key === 'ArrowRight' || key === 'ArrowLeft') return ids[Math.max(0, Math.min(ids.length - 1, i + (key === 'ArrowRight' ? 1 : -1)))];
    const di = dists.indexOf(r.d) + (key === 'ArrowDown' ? 1 : -1); if (di < 0 || di >= dists.length) return foc;
    const nx = order.filter((x) => recs.get(x).d === dists[di]); return nx[Math.min(i, nx.length - 1)] || foc;
  }
  // the camera's keys (opt.camera): + and - zoom, [ and ] turn, 0 goes home; the device keys stay as they were
  const CAM_KEYS = { '+': () => view.zoom(1 / 1.25), '=': () => view.zoom(1 / 1.25), '-': () => view.zoom(1.25), '[': () => view.turn(-.2), ']': () => view.turn(.2), 0: () => view.go('reset') };
  const onKey = (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (opt.camera && CAM_KEYS[e.key]) { e.preventDefault(); hideTip(); CAM_KEYS[e.key](); return; }
    if (e.key.startsWith('Arrow')) { e.preventDefault(); hideTip(); foc = move(e.key); kbOn = Boolean(foc); repaintMarks(); say(foc); }
    else if ((e.key === 'Enter' || e.key === ' ') && foc) { e.preventDefault(); hideTip(); opt.pick(foc); }
    else if (e.key === 'Escape') { foc = null; kbOn = false; repaintMarks(); live.textContent = ''; }
  };
  const onFocus = () => { if (ptr) return; foc = foc && recs.has(foc) ? foc : (selected && recs.has(selected) ? selected : order[0] || null); kbOn = Boolean(foc); repaintMarks(); if (foc) say(foc); };
  const onBlur = () => { kbOn = false; ptr = false; repaintMarks(); live.textContent = ''; };
  const onPtr = () => { ptr = true; if (kbOn) { kbOn = false; repaintMarks(); } };
  cv.addEventListener('keydown', onKey); cv.addEventListener('focus', onFocus); cv.addEventListener('blur', onBlur); cv.addEventListener('pointerdown', onPtr, true);

  // ---------- feed ----------
  const offs = [];
  for (const ev of ['reset', 'device', 'update', 'vuln', 'finding', 'run', 'stage', 'done', 'tick']) offs.push(feed.on(ev, schedule));
  const ro = new ResizeObserver(() => schedule()); ro.observe(root);
  document.fonts?.ready?.then(() => { if (root.isConnected) schedule(); });

  return {
    ring: () => (ringF == null ? null : ringShare()),
    render, schedule, repaintMarks, twinSVG, redrawTwin: twin, levelText, hostPos, COL, view, wake,
    recs: () => recs, dists: () => dists, selected: () => selected,
    select(id) { selected = id || null; repaintMarks(); twin(); },
    screenPosition(id) {
      const r = recs.get(id); if (!r) return null;
      const rc = cv.getBoundingClientRect(), [x, y] = hostPos(r), px = rc.left + x, py = rc.top + y;
      if (!Number.isFinite(px)) return null;                   // behind a turned eye
      return px < rc.left || px > rc.right || py < rc.top || py > rc.bottom ? null : [px, py];
    },
    destroy() {
      offs.forEach((f) => f()); ro.disconnect(); clearTimeout(pending); cancelAnimationFrame(raf); cancelAnimationFrame(marksRaf); clearTimeout(hoverT);
      cancelAnimationFrame(aliveRaf); cancelAnimationFrame(calmRaf); cancelAnimationFrame(camRaf); cancelAnimationFrame(twRaf); document.removeEventListener('visibilitychange', onVis);
      cv.removeEventListener('pointerdown', onDown); cv.removeEventListener('pointerup', onUp); cv.removeEventListener('pointercancel', onUp); cv.removeEventListener('wheel', onWheel);
      cv.removeEventListener('pointermove', onMove); cv.removeEventListener('pointerleave', onLeave); cv.removeEventListener('click', onClick);
      cv.removeEventListener('keydown', onKey); cv.removeEventListener('focus', onFocus); cv.removeEventListener('blur', onBlur); cv.removeEventListener('pointerdown', onPtr, true);
      hideTip();
    },
  };
}

// NEXT 177: the map's big 2D view writes each group's name (a 4.6 line over a 3 line: baseline y spans y - 4.2 .. y + 4.8) over its
// group. boxes: [{ x: centre, top, bottom: the group's ring, w: the block's width }], in view-box units (268 x 150). Each, in order,
// takes the first spot that overlaps no block placed before it and stays inside the box: over its ring, under it, then further
// out by one line at a time; none free: the first spot inside the box. Returns the baselines, in the order given.
export function nameSpots(boxes) {
  const placed = [], H0 = 4.2, H1 = 4.8, W = 268, HT = 150;
  const inside = (y) => y - H0 >= 0 && y + H1 <= HT;
  const hits = (b, y) => placed.some((p) => Math.abs(p.x - b.x) < (p.w + b.w) / 2 + 1 && y - H0 < p.y + H1 + .5 && p.y - H0 < y + H1 + .5);
  return boxes.map((b0) => {
    const b = { ...b0, x: Math.min(W - b0.w / 2, Math.max(b0.w / 2, b0.x)) }, up = b.top - 6.5, down = b.bottom + 5.5, spots = [];
    for (let k = 0; k < 6; k++) spots.push(up - 9.5 * k, down + 9.5 * k);
    const ok = spots.filter(inside), y = ok.find((v) => !hits(b, v)) ?? ok[0] ?? Math.min(HT - H1, Math.max(H0, up));
    placed.push({ ...b, y });
    return y;
  });
}

// Live (item 2): a box on the scene never shrinks while the host keeps its size, so a card whose words get shorter (the step card)
// or longer leaves the field where it was, or moves it once; a box near an earlier one (both edges within 40 px) grows it, any other
// is added. Pure.
export function stickBoxes(was, now) {
  const out = was.map((o) => ({ ...o }));
  for (const c of now) {
    const o = out.find((p) => Math.abs(p.l - c.l) < 40 && Math.abs(p.r - c.r) < 40);
    if (o) { o.l = Math.min(o.l, c.l); o.r = Math.max(o.r, c.r); o.t = Math.min(o.t, c.t); o.b = Math.max(o.b, c.b); } else out.push({ ...c });
  }
  return out;
}

// Live (finish pass item 4, Swayam 29 Nov 20:56): the devices whose names are written beside them: lit critical, then high, the most
// known vulnerabilities first (then by id, so the same scan names the same devices), at most max. Pure.
export function worstTags(recs, max = 8) {
  const rank = { critical: 0, high: 1 };
  return recs.filter((r) => r.lit && r.level in rank).sort((a, b) => rank[a.level] - rank[b.level] || b.cves - a.cves || String(a.id).localeCompare(String(b.id))).slice(0, max).map((r) => r.id);
}


// build 9 frame C (Swayam 29 Nov 22:44, his OK 22:56: "ok build with the first but make sure they are properly alligned"): each
// network one ring with its subnet on the ring's top line; its groups' rings inside it in one row (two rows only when one row would
// be too small to read: under NEST.READ px an orbit), the names on one baseline per row (a name wider than its ring takes two
// lines, upward), the rings evenly spaced (equal gaps between the columns) and vertically centred in the network ring; the network
// ring centred between the walls it is given (room.bl, room.br), its subnet below the horizon, clear of every card, button and the
// twin. A list of networks: more sit side by side, each its own ring. Host px at home: the caller takes every point to the ground
// the same way, so from any view a dot stays in its group and a group in its network. Pure: node runs it from this file.
export const NEST = { SQ: .5, READ: 20, GAP: 32, M: 10, EDGE: 72, FLOOR: .6, PACK: 'front', GAP_MAX: 28, DOT: 12, RMIN: 30, OUT_K: .88, SQS: [.5, .55, .6, .65, .7], GROW: 1.3 };   // EDGE (build 10): the ring keeps this far off the host's sides (4% of a narrower host, never under 28)
// a point of the network ring (a superellipse: n 2 is the ellipse; a squarer n only where the ellipse would leave the groups too small)
export const ringPt = (cx, cy, rx, ry, n, a) => { const c = Math.cos(a), s = Math.sin(a); return [cx + Math.sign(c) * Math.abs(c) ** (2 / n) * rx, cy + Math.sign(s) * Math.abs(s) ** (2 / n) * ry]; };
// build 10 review: a lone group's name sits inside its ring's top (host px: its bottom edge), by 0.4 of the ring's projected height, at
// most 48 px; a ring under 90 px tall gets no name inside (it would cover the lights): null, the name keeps its old spot over the ring.
export const soloNameY = (top, bot) => (bot - top < 90 ? null : top + Math.min(48, .4 * (bot - top)));
export const nestArea = (a, b, n) => 4 * a * b * Math.exp(2 * lgam(1 + 1 / n) - lgam(1 + 2 / n));   // a superellipse's area
function lgam(x) {                    // ln Γ(x), x > 0 (Lanczos, g = 7)
  const c = [0.99999999999980993, 676.5203681218851, -1259.1392167224028, 771.32342877765313, -176.61502916214059, 12.507343278686905, -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7];
  if (x < .5) return Math.log(Math.PI / Math.sin(Math.PI * x)) - lgam(1 - x);
  x -= 1; let a = c[0]; const t = x + 7.5; for (let i = 1; i < 9; i++) a += c[i] / (x + i);
  return .5 * Math.log(2 * Math.PI) + (x + .5) * Math.log(t) - t + Math.log(a);
}
export function orbitSlots(m) {      // the first (the worst) in the middle, then orbits of 6, 12, 18 ... at unit radius 1, 2, 3 ...
  const pts = []; let k = 0, i = 0;
  while (i < m) { const n = k ? Math.min(6 * k, m - i) : 1; for (let j = 0; j < n; j++, i++) { const a = -Math.PI / 2 + j / n * Math.PI * 2 + k * .4; pts.push(k ? [Math.cos(a) * k, Math.sin(a) * k * NEST.SQ] : [0, 0]); } k++; }
  return { pts, rings: Math.max(1, k - 1) };
}
// ring pack (Swayam 30 Nov 00:3x on build 10: "I want efficient use of space there should [not] be so much left out space between
// them"; the laptop's spec 11:49): each group's ring sized by its device count (area ~ the count, with a readable floor: dots never
// touch), its devices on orbits spread by area (orbitPlan), the rings packed tight (NEST.PACK 'circle': the biggest in the middle and
// the others round it, in a network circle; 'rows': rows, the biggest in the middle of each, in a hugging ellipse), each name over its
// own ring, the network ring 16-26 px outside the outermost ring or name, the subnet on its top line clear of every name and ring. The
// packing is worked in "round" space (host y over the rings' flatness sq), then the whole shape grown to the largest size that keeps
// clear of every card (sq picked from NEST.SQS for the largest groups: the free scene's own shape).
const opMemo = new Map();
export function orbitPlan(m, sq = 1, h = 0) {   // sq: the ring's flatness; each orbit turned to keep its dots farthest from the orbit inside it; h: the hole (the name's room, unit radius of the outer orbit)
  const key = `${m}|${sq}|${h}`; if (opMemo.has(key)) return opMemo.get(key);
  if (m <= 1) return { orb: [], pts: [[0, 0]] };
  if (h > 0) {                       // RING-B-30N (Swayam 14:0x): no dot in the middle (the name sits there); K orbits evenly across the band h..1, dots by circumference
    const s0 = Math.sqrt(Math.PI * (1 - h * h) / m * 2 / Math.sqrt(3)), K0 = Math.max(1, Math.round((1 - h) / s0) + 1);   // a hexagonal spread's spacing: the band filled evenly, no empty middle
    let best = null;
    for (let K = K0; K >= 1 && !best; K--) {
      const d = K > 1 ? (1 - h) / (K - 1) : 0, rho = Array.from({ length: K }, (_, i) => (K > 1 ? h + d * i : 1)), tot = rho.reduce((t, r) => t + r, 0);
      const raw = rho.map((r) => m * r / tot), n = raw.map(Math.floor);
      raw.map((v, i) => [v - n[i], i]).sort((p, q) => q[0] - p[0] || q[1] - p[1]).slice(0, m - n.reduce((t, v) => t + v, 0)).forEach(([, i]) => { n[i]++; });
      if (n.some((c) => c < 1)) continue;
      const arc = Math.min(...rho.map((r, i) => (n[i] > 1 ? 2 * r * Math.sin(Math.PI / n[i]) : 2 * r))), sp = K > 1 ? Math.min(arc, d) : arc;   // the closest two dots, about
      if (!best || sp > best.sp + 1e-9) best = { sp, rho, n };
    }
    const orb = [], pts = []; let inner = null;
    const dist = (p, q) => Math.hypot(p[0] - q[0], (p[1] - q[1]) * sq);
    best.n.forEach((cnt, i) => {
      const rho = best.rho[i]; orb.push(rho); let pick = null;
      for (let f = 0; f < 8; f++) {
        const ring = Array.from({ length: cnt }, (_, j) => { const t = -Math.PI / 2 + (j + f / 8 + (cnt % 2 ? 0 : .5)) / cnt * 2 * Math.PI; return [Math.cos(t) * rho, Math.sin(t) * rho]; });
        let dd = Infinity; if (inner) for (const p of ring) for (const q of inner) dd = Math.min(dd, dist(p, q));
        if (!pick || dd > pick.d + 1e-9) pick = { d: dd, ring };
        if (!inner) break;
      }
      pts.push(...pick.ring); inner = pick.ring;
    });
    const out = { orb, pts }; opMemo.set(key, out); return out;
  }
  let K = 1; while (3 * K * (K + 1) < m - 1) K++;
  const rest = m - 1, tot = K * (K + 1) / 2, raw = Array.from({ length: K }, (_, i) => rest * (i + 1) / tot), n = raw.map(Math.floor);
  raw.map((v, i) => [v - n[i], i]).sort((p, q) => q[0] - p[0] || q[1] - p[1]).slice(0, rest - n.reduce((s, v) => s + v, 0)).forEach(([, i]) => { n[i]++; });
  for (let i = 0; i < K; i++) if (!n[i]) { const j = n.indexOf(Math.max(...n)); n[j]--; n[i]++; }
  const orb = [], pts = [[0, 0]]; let c = 1, inner = [[0, 0]];
  const dist = (p, q) => Math.hypot(p[0] - q[0], (p[1] - q[1]) * sq);
  n.forEach((cnt, i) => {
    const rho = Math.sqrt((2 * c + cnt) / (2 * m)); orb.push(rho);   // the middle of its band by area: an even spread, no empty middle or edge
    let best = null;
    for (let f = 0; f < 8; f++) {
      const ring = Array.from({ length: cnt }, (_, j) => { const t = -Math.PI / 2 + (j + f / 8) / cnt * 2 * Math.PI; return [Math.cos(t) * rho, Math.sin(t) * rho]; });
      let d = Infinity; for (const p of ring) for (const q of inner) d = Math.min(d, dist(p, q));   // against the orbit inside it (the nearest)
      if (!best || d > best.d + 1e-9) best = { d, ring };
    }
    pts.push(...best.ring); inner = best.ring; c += cnt;
  });
  const out = { orb, pts }; opMemo.set(key, out); return out;
}
const circ3 = (a, b, c) => {          // the circle through three points (the widest pair's when they are in a line)
  const d = 2 * (a[0] * (b[1] - c[1]) + b[0] * (c[1] - a[1]) + c[0] * (a[1] - b[1]));
  if (Math.abs(d) < 1e-9) { const pr = [[a, b], [a, c], [b, c]].sort((p, q) => Math.hypot(q[0][0] - q[1][0], q[0][1] - q[1][1]) - Math.hypot(p[0][0] - p[1][0], p[0][1] - p[1][1]))[0]; return [[(pr[0][0] + pr[1][0]) / 2, (pr[0][1] + pr[1][1]) / 2], Math.hypot(pr[0][0] - pr[1][0], pr[0][1] - pr[1][1]) / 2]; }
  const a2 = a[0] ** 2 + a[1] ** 2, b2 = b[0] ** 2 + b[1] ** 2, c2 = c[0] ** 2 + c[1] ** 2;
  const x = (a2 * (b[1] - c[1]) + b2 * (c[1] - a[1]) + c2 * (a[1] - b[1])) / d, y = (a2 * (c[0] - b[0]) + b2 * (a[0] - c[0]) + c2 * (b[0] - a[0])) / d;
  return [[x, y], Math.hypot(a[0] - x, a[1] - y)];
};
export function hull(P) {            // the convex hull (monotone chain), counter-clockwise
  const p = P.slice().sort((a, b) => a[0] - b[0] || a[1] - b[1]); if (p.length < 3) return p;
  const cr = (o, a, b) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]), lo = [], up = [];
  for (const q of p) { while (lo.length > 1 && cr(lo[lo.length - 2], lo[lo.length - 1], q) <= 0) lo.pop(); lo.push(q); }
  for (let i = p.length - 1; i >= 0; i--) { const q = p[i]; while (up.length > 1 && cr(up[up.length - 2], up[up.length - 1], q) <= 0) up.pop(); up.push(q); }
  return lo.slice(0, -1).concat(up.slice(0, -1));
}
export function minCircle(P) {       // the smallest circle round the points (Welzl, a fixed shuffle: the same points give the same circle)
  const p = P.slice(); let s = 7;
  for (let i = p.length - 1; i > 0; i--) { s = (s * 16807) % 2147483647; const j = s % (i + 1); [p[i], p[j]] = [p[j], p[i]]; }
  let c = [p[0][0], p[0][1]], r = 0; const out = (q) => Math.hypot(q[0] - c[0], q[1] - c[1]) > r + 1e-7;
  for (let i = 1; i < p.length; i++) if (out(p[i])) {
    c = [p[i][0], p[i][1]]; r = 0;
    for (let j = 0; j < i; j++) if (out(p[j])) {
      c = [(p[i][0] + p[j][0]) / 2, (p[i][1] + p[j][1]) / 2]; r = Math.hypot(p[i][0] - c[0], p[i][1] - c[1]);
      for (let k = 0; k < j; k++) if (out(p[k])) [c, r] = circ3(p[i], p[j], p[k]);
    }
  }
  return [c, r];
}
// nets: [{ groups: [{ m, nameW, nameW2?, LH2? }] }] (nameW: the name block's width on one line; nameW2 / LH2: on two lines);
// room: { W, hz, bot, bl, br, boxes: [{ l, r, t, b }], LH (a name block's height), NH and NW (the subnet's block), pack? ('circle' | 'rows') }
const frontMemo = new Map();   // RING-B-30N: the packing order per set of counts (packFront)
const hint = new Map();   // the last size per scene + group count + option: a new device moves it a little
export function nestPlan(nets0, room) {
  const nets = nets0.filter((w) => w.groups?.length);   // review SHOULD 6: a network with no group has no ring
  if (!nets.length) return { u: 0, cols: 0, nets: [] };
  const { W, hz, bot, boxes = [], LH = 40, NH = 26, NW = 200 } = room, L = Math.max(28, Math.min(NEST.EDGE, W * .04)), R = W - L, M = NEST.M;
  const bl = Math.max(L, room.bl ?? L), br = Math.min(R, room.br ?? R);   // build 10 (map 1920): with no card beside the ground, the ring still keeps off the screen's edge, under the filter card
  let PACK = room.pack || NEST.PACK; const IN = PACK === 'front', G = IN ? 4 : Math.min(NEST.GAP_MAX, Math.max(14, W * .016)), NG = 10;   // IN (RING-B-30N): each name inside its ring: it costs no packing room; rings 4 px apart (pen 16:4x: padding 4, margin 8)   // G: ring to ring (host px across); NG: a name to anything
  const amin = new Map();             // the smallest ring that keeps its dots NEST.DOT px apart and off its line, per (count, flatness)
  const aMin = (m, sq, h = 0) => {
    const key = `${m}|${sq}|${h}`; if (amin.has(key)) return amin.get(key);
    const { pts } = orbitPlan(m, sq, h); let d = Infinity;
    for (let i = 0; i < pts.length; i++) for (let j = 0; j < i; j++) d = Math.min(d, Math.hypot(pts[i][0] - pts[j][0], (pts[i][1] - pts[j][1]) * sq));
    const outer = Math.max(0, ...pts.map(([x, y]) => Math.hypot(x, y)));
    const a = h > 0   // with a hole the outer orbit is at 1: the orbits shrink under 0.88 on a small ring (groupAt's sh); what binds is dots 12 px apart and 9 px off the line
      ? Math.max(NEST.RMIN, Number.isFinite(d) ? NEST.DOT / d / NEST.OUT_K : 0, Number.isFinite(d) ? NEST.DOT / d * outer + 9 : 0)
      : Math.max(NEST.RMIN, Number.isFinite(d) ? NEST.DOT / d / NEST.OUT_K : 0, outer ? 9 / (1 - outer * NEST.OUT_K) : 0);
    amin.set(key, a); return a;
  };
  // one group at size k (host px of radius per sqrt(device)): its ring, orbits and name block, in round space (y / sq)
  const holeOf = (g, a, sq) => {          // IN: the hole for the name block (its full size, two lines) as a share of the outer orbit, 0.3-0.6 in 0.05 steps
    if (!IN || g.m < 2) return 0;
    const A = Math.hypot(g.nameW / 2, LH / 2 / sq) + NEST.DOT / 2 + 2;
    return Math.round(Math.min(.6, Math.max(.3, A / (a * NEST.OUT_K))) * 20) / 20;
  };
  const groupAt = (g, k, sq) => {
    const h = holeOf(g, Math.max(k * Math.sqrt(g.m), aMin(g.m, sq, .6)), sq);
    const a = Math.max(k * Math.sqrt(g.m), aMin(g.m, sq, h)), op = orbitPlan(g.m, sq, h), two = g.nameW > 2.2 * a && g.nameW2 != null && g.nameW2 < g.nameW;
    const out = Math.max(0, ...op.orb), sh = out ? Math.min(NEST.OUT_K, (1 - 9 / a) / out) : 1;   // the outer orbit at most 0.88 of the ring, its dots off the line
    if (IN) return { m: g.m, a, nameW: 0, nameIn: g.nameW, lh: 0, lines: 1, hole: h, rings: op.orb.length, orb: op.orb.map((o) => o * sh * a), pts: op.pts.map(([x, y]) => [x * sh * a, y * sh * a * sq]) };
    return { m: g.m, a, nameW: two ? g.nameW2 : g.nameW, lh: two ? (g.LH2 ?? LH) : LH, lines: two ? 2 : 1, rings: op.orb.length, orb: op.orb.map((o) => o * sh * a), pts: op.pts.map(([x, y]) => [x * sh * a, y * sh * a * sq]) };
  };
  // round space: circle (x, y, a); its name block over it: bottom 6 px (host) over the ring's top
  const nameBox = (g, x, y, sq) => ({ l: x - g.nameW / 2, r: x + g.nameW / 2, b: y - g.a - 6 / sq, t: y - g.a - 6 / sq - g.lh / sq });
  const rcd = (b, x, y) => Math.hypot(Math.max(b.l - x, 0, x - b.r), Math.max(b.t - y, 0, y - b.b));   // a box to a point
  const fits = (g, x, y, sq, placed) => {
    if (IN) return placed.every((p) => Math.hypot(p.x - x, p.y - y) >= p.a + g.a + G - 1e-6);
    const nb = nameBox(g, x, y, sq), ng = NG / sq;
    for (const p of placed) {
      if (Math.hypot(p.x - x, p.y - y) < p.a + g.a + G - 1e-6) return false;
      if (rcd(p.nb, x, y) < g.a + ng || rcd(nb, p.x, p.y) < p.a + ng) return false;
      if (!(nb.l >= p.nb.r + NG || p.nb.l >= nb.r + NG || nb.t >= p.nb.b + ng || p.nb.t >= nb.b + ng)) return false;
    }
    return true;
  };
  // 'circle': the biggest first, then each next (by size) where the smallest circle round all of them so far stays smallest
  const keyPts = (p) => [...Array.from({ length: 16 }, (_, t) => [p.x + Math.cos(t / 8 * Math.PI) * p.a * 1.02, p.y + Math.sin(t / 8 * Math.PI) * p.a * 1.02]), [p.nb.l, p.nb.t], [p.nb.r, p.nb.t]];
  const ring16 = (C) => (C[1] ? Array.from({ length: 16 }, (_, t) => [C[0][0] + Math.cos(t / 8 * Math.PI) * C[1] / Math.cos(Math.PI / 16), C[0][1] + Math.sin(t / 8 * Math.PI) * C[1] / Math.cos(Math.PI / 16)]) : [C[0]]);
  const packCircle = (gs, sq) => {
    const order = gs.map((g, i) => i).sort((i, j) => gs[j].a - gs[i].a || i - j), placed = [];
    let pts = [], C = [[0, 0], 0];
    for (const i of order) {
      const g = gs[i]; let best = null;
      const tryAt = (x, y) => {
        if (!fits(g, x, y, sq, placed)) return;
        const kp = keyPts({ ...g, x, y, nb: nameBox(g, x, y, sq) }), inside = kp.every((q) => Math.hypot(q[0] - C[0][0], q[1] - C[0][1]) <= C[1] + 1e-6);
        const c2 = inside ? C : minCircle([...ring16(C), ...kp]), d = Math.hypot(x - C[0][0], y - C[0][1]);   // the circle so far stands for its points (an upper bound, cheap)
        if (!best || c2[1] < best.c[1] - 1e-6 || (c2[1] < best.c[1] + 1e-6 && d < best.d - 1e-6)) best = { c: c2, d, x, y, kp };
      };
      if (!placed.length) tryAt(0, 0);
      for (let p = 0; p < placed.length; p++) {
        const P = placed[p], dp = P.a + g.a + G;
        for (let t = 0; t < 16; t++) {   // out along each ray to the first spot clear of the rings and names (a name between two rings pushes them apart)
          const ux = Math.cos((t + .5) / 8 * Math.PI), uy = Math.sin((t + .5) / 8 * Math.PI), lim = dp + 2.2 * (P.lh + g.lh) / sq + 3 * NG / sq, st = Math.max(3, (lim - dp) / 12);
          let lo = dp - st, hi = null; for (let d = dp; d <= lim; d += st) { if (fits(g, P.x + ux * d, P.y + uy * d, sq, placed)) { hi = d; break; } lo = d; }
          if (hi == null) continue;
          if (hi > dp) for (let it = 0; it < 4; it++) { const mid = (lo + hi) / 2; if (fits(g, P.x + ux * mid, P.y + uy * mid, sq, placed)) hi = mid; else lo = mid; }
          tryAt(P.x + ux * hi, P.y + uy * hi);
        }
        for (let q = 0; q < p; q++) {
          const Q = placed[q], dq = Q.a + g.a + G, dx = Q.x - P.x, dy = Q.y - P.y, D = Math.hypot(dx, dy);
          if (D < 1e-9 || D > dp + dq || D < Math.abs(dp - dq)) continue;
          const aa = (dp * dp - dq * dq + D * D) / (2 * D), h = Math.sqrt(Math.max(0, dp * dp - aa * aa)), mx = P.x + aa * dx / D, my = P.y + aa * dy / D;
          tryAt(mx + h * dy / D, my - h * dx / D); tryAt(mx - h * dy / D, my + h * dx / D);
        }
      }
      if (!best) { const x = C[0][0] + C[1] + g.a + G + g.nameW / 2, y = C[0][1], kp = keyPts({ ...g, x, y, nb: nameBox(g, x, y, sq) }); best = { x, y, kp, c: minCircle([...pts, ...kp]) }; }   // never needed in practice
      placed.push({ ...g, i, x: best.x, y: best.y, nb: nameBox(g, best.x, best.y, sq) }); pts = [...pts, ...best.kp]; C = placed.length > 1 ? minCircle(pts) : best.c;
    }
    return placed.sort((p, q) => p.i - q.i);
  };
  // 'rows': rows of rings, the biggest in the middle of each, each ring as close to the last as the rings and names allow
  const packRows = (gs, sq, nr) => {
    const order = gs.map((g, i) => i).sort((i, j) => gs[j].a - gs[i].a || i - j), rows = Array.from({ length: nr }, () => ({ ids: [], w: 0 }));
    for (const i of order) { const r = rows.reduce((b, q) => (q.w < b.w ? q : b)); r.ids.push(i); r.w += Math.max(2 * gs[i].a, gs[i].nameW) + G; }
    const placed = [], gap = (lo, hi, ok) => { for (let k = 0; k < 24; k++) { const mid = (lo + hi) / 2; if (ok(mid)) hi = mid; else lo = mid; } return hi; };
    rows.forEach((row, ri) => {
      const mid = []; row.ids.forEach((i, k) => (k % 2 ? mid.push(i) : mid.unshift(i)));   // the biggest in the middle, smaller outward
      const line = [];
      for (const i of mid) {
        const g = gs[i];
        const x = line.length ? gap(line[line.length - 1].x, line[line.length - 1].x + 4 * (g.a + line[line.length - 1].a + G) + g.nameW, (x) => fits(g, x, 0, sq, line)) : 0;
        line.push({ ...g, i, x, y: 0, nb: nameBox(g, x, 0, sq) });
      }
      const xl = Math.min(...line.map((p) => Math.min(p.x - p.a, p.nb.l))), xr = Math.max(...line.map((p) => Math.max(p.x + p.a, p.nb.r))), sh = -(xl + xr) / 2;
      line.forEach((p) => { p.x += sh; p.nb = nameBox(p, p.x, 0, sq); });
      if (ri) {
        const lo = Math.max(...placed.map((p) => p.y)), dy = gap(lo, lo + 4 * Math.max(...placed.map((p) => p.a), ...line.map((p) => p.a)) + 4 * LH / sq + 200, (y) => line.every((p) => fits(p, p.x, y, sq, placed)));
        line.forEach((p) => { p.y = dy; p.nb = nameBox(p, p.x, dy, sq); });
      }
      placed.push(...line);
    });
    return placed.sort((p, q) => p.i - q.i);
  };
  // 'front' (RING-B-30N, Swayam 14:0x "circular packing ... it should not feel empty"): front-chain packing, after d3-hierarchy's
  // packSiblings (https://github.com/d3/d3-hierarchy, src/pack/siblings.js; Wang et al. 2006, "Visualization of large hierarchical
  // data by circle packing"), reimplemented; d3-hierarchy is
  // Copyright 2010-2021 Mike Bostock, ISC licence: "Permission to use, copy, modify, and/or distribute this software for any purpose
  // with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.
  // THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
  // WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
  // CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
  // NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE."
  // The biggest first; each next circle tangent to two neighbours on the front chain, the pair nearest the middle.
  const packFront = (gs, sq) => {     // the order with the smallest network circle: every order up to 5 groups, else swaps from a few starts (240 tries);
    // found once per set of counts and kept (the size search then packs the same order: no jumps as k moves)
    // the order is chosen on sizes by count alone, the groups taken biggest first (then by name width): the same at any size and in any input order, live or reloaded
    const cp = gs.map((g, i) => i).sort((i, j) => gs[j].m - gs[i].m || (gs[j].nameIn ?? 0) - (gs[i].nameIn ?? 0) || i - j), gp = cp.map((i) => ({ ...gs[i], a: 10 * Math.sqrt(gs[i].m) }));
    const key = cp.map((i) => `${gs[i].m}:${Math.round(gs[i].nameIn ?? 0)}`).join(',');
    const rOf = (o, on = gp) => { const ps = packOrder(on, o); return [minCircle(hull(ps.flatMap((p) => Array.from({ length: 16 }, (_, t) => [p.x + Math.cos(t / 8 * Math.PI) * p.a, p.y + Math.sin(t / 8 * Math.PI) * p.a]))))[1], ps]; };
    let o = frontMemo.get(key);
    if (!o) {
      const by = gp.map((g, i) => i); let best = { r: rOf(by)[0], o: by };
      const tryO = (q) => { const r = rOf(q)[0]; if (r < best.r - 1e-6) { best = { r, o: q.slice() }; return true; } return false; };
      if (gs.length <= 5) { const perm = (a, k) => { if (k === a.length) { tryO(a); return; } for (let i = k; i < a.length; i++) { [a[k], a[i]] = [a[i], a[k]]; perm(a, k + 1); [a[k], a[i]] = [a[i], a[k]]; } }; perm(by.slice(), 0); }
      else {
        let sd = 11, n = 0; const rnd = () => ((sd = (sd * 16807) % 2147483647) / 2147483647), alt = [], lo = [...by];
        while (lo.length) { alt.push(lo.shift()); if (lo.length) alt.push(lo.pop()); }
        tryO(alt); for (let t = 0; t < 6; t++) tryO([by[0], ...by.slice(1).sort(() => rnd() - .5)]);
        for (let better = true; better && n < 240;) { better = false; for (let a = 0; a < gp.length && n < 240; a++) for (let b = a + 1; b < gp.length && n < 240; b++) { const q = best.o.slice(); [q[a], q[b]] = [q[b], q[a]]; n++; if (tryO(q)) better = true; } }
      }
      o = best.o.map((j) => cp[j]); if (frontMemo.size > 64) frontMemo.clear(); frontMemo.set(key, o);
    }
    return rOf(o, gs)[1];
  };
  const packOrder = (gs, order) => {
    const C = order.map((i) => ({ i, r: gs[i].a + G / 2, x: 0, y: 0 }));
    const put = (b, a, c) => {       // c tangent to a and b
      const dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy;
      if (!d2) { c.x = a.x + c.r; c.y = a.y; return; }
      const a2 = (a.r + c.r) ** 2, b2 = (b.r + c.r) ** 2;
      if (a2 > b2) { const x = (d2 + b2 - a2) / (2 * d2), y = Math.sqrt(Math.max(0, b2 / d2 - x * x)); c.x = b.x - x * dx - y * dy; c.y = b.y - x * dy + y * dx; }
      else { const x = (d2 + a2 - b2) / (2 * d2), y = Math.sqrt(Math.max(0, a2 / d2 - x * x)); c.x = a.x + x * dx - y * dy; c.y = a.y + x * dy + y * dx; }
    };
    const hits = (a, b) => { const dr = a.r + b.r - 1e-6, dx = b.x - a.x, dy = b.y - a.y; return dr > 0 && dr * dr > dx * dx + dy * dy; };
    const score = (nd) => { const a = nd.c, b = nd.next.c, ab = a.r + b.r, x = (a.x * b.r + b.x * a.r) / ab, y = (a.y * b.r + b.y * a.r) / ab; return x * x + y * y; };
    const n = C.length;
    if (n > 1) { C[0].x = -C[1].r; C[1].x = C[0].r; }
    if (n > 2) {
      put(C[1], C[0], C[2]);
      let a = { c: C[0] }, b = { c: C[1] }, c = { c: C[2] };
      a.next = c.prev = b; b.next = a.prev = c; c.next = b.prev = a;
      pack: for (let i = 3; i < n; i++) {
        put(a.c, b.c, C[i]); c = { c: C[i] };
        let j = b.next, k = a.prev, sj = b.c.r, sk = a.c.r;
        do {
          if (sj <= sk) { if (hits(j.c, c.c)) { b = j; a.next = b; b.prev = a; i--; continue pack; } sj += j.c.r; j = j.next; }
          else { if (hits(k.c, c.c)) { a = k; a.next = b; b.prev = a; i--; continue pack; } sk += k.c.r; k = k.prev; }
        } while (j !== k.next);
        c.prev = a; c.next = b; a.next = b.prev = b = c;
        let aa = score(a);
        while ((c = c.next) !== b) { const ca = score(c); if (ca < aa) { a = c; aa = ca; } }
        b = a.next;
      }
    }
    const out = new Array(gs.length); for (const q of C) out[q.i] = { ...gs[q.i], i: q.i, x: q.x, y: q.y, nb: { l: q.x, r: q.x, t: q.y, b: q.y } };
    return out;
  };
  // the network ring round the packed groups (round space), the subnet's block on its top line clear of every name and ring
  const outline = (ps, sq, grow, mode) => {
    const mg = IN ? 8 : Math.min(26, 16 / sq), pts = [];
    for (const p of ps) {
      for (let t = 0; t < 32; t++) pts.push([p.x + Math.cos(t / 16 * Math.PI) * (p.a + mg) / Math.cos(Math.PI / 32), p.y + Math.sin(t / 16 * Math.PI) * (p.a + mg) / Math.cos(Math.PI / 32)]);
      if (!IN) for (const [x, y] of [[p.nb.l - mg, p.nb.t - mg], [p.nb.r + mg, p.nb.t - mg], [p.nb.l - mg, p.nb.b], [p.nb.r + mg, p.nb.b]]) pts.push([x, y]);
    }
    let o;
    if (mode === 'rows') {
      let best = null; const xs = pts.map((q) => q[0]), ys = pts.map((q) => q[1]), cx = (Math.min(...xs) + Math.max(...xs)) / 2, y0 = (Math.min(...ys) + Math.max(...ys)) / 2;
      const H = hull(pts);            // a centred convex ring holds every point once it holds their hull
      for (const en of [2, 2.5, 3]) {
        const hy = Math.max(...H.map(([, y]) => Math.abs(y - y0))) * 1.0001;
        const area = (ry) => { let rx = 0; for (const [x, y] of H) rx = Math.max(rx, Math.abs(x - cx) / Math.max(.02, 1 - Math.abs((y - y0) / ry) ** en) ** (1 / en)); return [nestArea(rx, ry, en), rx]; };
        const gr = (Math.sqrt(5) - 1) / 2; let lo = hy, hi = hy * 2.6, m1 = hi - gr * (hi - lo), m2 = lo + gr * (hi - lo), f1 = area(m1)[0], f2 = area(m2)[0];
        for (let it = 0; it < 18; it++) { if (f1 < f2) { hi = m2; m2 = m1; f2 = f1; m1 = hi - gr * (hi - lo); f1 = area(m1)[0]; } else { lo = m1; m1 = m2; f1 = f2; m2 = lo + gr * (hi - lo); f2 = area(m2)[0]; } }
        const ry = (lo + hi) / 2, [A, rx] = area(ry);
        if (!best || A < best.A) best = { A, cx, cy: y0, rx, ry, n: en };
      }
      o = best;
    } else { const [[cx, cy], r] = minCircle(hull(pts)); o = { cx, cy, rx: r, ry: r, n: 2 }; }
    // the subnet's block on the ring's line: at its top, else slid along the top arc to the nearest spot clear of every name and ring
    const hh = NH / 2 / sq, blk = (x, y) => ({ l: x - NW / 2, r: x + NW / 2, t: y - hh, b: y + hh });
    if (IN) o.lab = [o.cx, o.cy - o.ry - hh + 2 / sq];   // IN: the subnet a tab standing on the outline's top (no room taken inside)
    const free = (bk, skip) => ps.every((p) => p === skip || (rcd(bk, p.x, p.y) >= p.a + NG / sq && (bk.l >= p.nb.r + NG || p.nb.l >= bk.r + NG || bk.t >= p.nb.b + NG / sq || p.nb.t >= bk.b + NG / sq)));
    for (let s = 0; s <= 28 && !o.lab; s++) for (const sg of s ? [-1, 1] : [1]) {
      const [x, y] = ringPt(o.cx, o.cy, o.rx, o.ry, o.n, -Math.PI / 2 + sg * s * .025); if (free(blk(x, y))) { o.lab = [x, y]; break; }
    }
    if (!o.lab) {                     // none: raise the top only (the bottom stays), the subnet at the top
      let t = 0; const top = () => ringPt(o.cx, o.cy - t / 2, o.rx * (mode !== 'rows' ? (o.ry + t / 2) / o.ry : 1), o.ry + t / 2, o.n, -Math.PI / 2);
      while (t < 4 * o.ry && !free(blk(...top()))) t += 4;
      if (mode !== 'rows') o.rx += t / 2; o.ry += t / 2; o.cy -= t / 2; o.lab = [o.cx, o.cy - o.ry];
    }
    if (!grow || IN) return o;   // IN: no growth (Swayam 14:0x: area follows the count; equal counts look equal)
    // then each ring grows into the room left round it, moving a little if it must (at most NEST.GROW of its size: the sizes still
    // follow the counts), smallest first; the network ring and the subnet stay where they are
    const inside = (x, y) => Math.abs((x - o.cx) / o.rx) ** o.n + Math.abs((y - o.cy) / o.ry) ** o.n <= 1, lb = blk(...o.lab);
    const okAt = (p, a, x, y) => {
      const q = { ...p, a }, nb = nameBox(q, x, y, sq);
      if (IN) { if (!fits(q, x, y, sq, ps.filter((r) => r !== p))) return false; for (let t = 0; t < 24; t++) if (!inside(x + Math.cos(t / 12 * Math.PI) * (a + mg), y + Math.sin(t / 12 * Math.PI) * (a + mg))) return false; return true; }
      if (!fits(q, x, y, sq, ps.filter((r) => r !== p))) return false;
      for (let t = 0; t < 24; t++) if (!inside(x + Math.cos(t / 12 * Math.PI) * (a + mg), y + Math.sin(t / 12 * Math.PI) * (a + mg))) return false;
      if (![[nb.l - mg, nb.t - mg], [nb.r + mg, nb.t - mg], [nb.l - mg, nb.b], [nb.r + mg, nb.b]].every(([u, v]) => inside(u, v))) return false;
      return rcd(lb, x, y) >= a + NG / sq && (lb.l >= nb.r + NG || nb.l >= lb.r + NG || lb.t >= nb.b + NG / sq || nb.t >= lb.b + NG / sq);
    };
    for (let round = 0; round < 3; round++) for (const p of [...ps].sort((u, v) => u.a0 - v.a0)) {
      const st = p.a0 * .03;
      for (let it = 0; it < 12 && p.a + st <= p.a0 * NEST.GROW + 1e-6; it++) {
        let hit = null;
        for (const d of [0, st, 2 * st]) { for (let t = 0; t < (d ? 16 : 1) && !hit; t++) { const x = p.x + Math.cos(t / 8 * Math.PI) * d, y = p.y + Math.sin(t / 8 * Math.PI) * d; if (okAt(p, p.a + st, x, y)) hit = [x, y]; } if (hit) break; }
        if (!hit) break;
        const k = (p.a + st) / p.a; p.a += st; p.x = hit[0]; p.y = hit[1]; p.orb = p.orb.map((v) => v * k); p.pts = p.pts.map(([x, y]) => [x * k, y * k]); p.nb = nameBox(p, p.x, p.y, sq);
      }
    }
    return o;
  };
  const shape = (k, sq, nr, grow = false) => nets.map((w) => {
    const mode = IN ? 'front' : (PACK === 'rows' && (w.groups.length > 1 || nets.length <= 3)) || w.groups.length > 12 ? 'rows' : 'circle';   // more than 12 groups (none today: 6 classes): rows, which cost far less; many one-group networks: the circle (cheap)
    const gs0 = w.groups.map((g) => groupAt(g, k, sq)), ps = mode === 'rows' ? packRows(gs0, sq, Math.min(PACK === 'rows' ? nr : Math.ceil(Math.sqrt(gs0.length)), gs0.length)) : mode === 'front' ? packFront(gs0, sq) : packCircle(gs0, sq);
    ps.forEach((p) => { p.a0 = p.a; });
    const o = outline(ps, sq, grow, mode);
    const gs = ps.map((p) => ({ m: p.m, a: p.a, b: p.a * sq, nameW: p.nameW, nameIn: p.nameIn, hole: p.hole, lh: p.lh, lines: p.lines, rings: p.rings, w: Math.max(2 * p.a, p.nameW), ou: p.orb[0] ?? 0, oq: sq,
      orb: p.orb, pts: p.pts, x: p.x - o.cx, y: (p.y - o.cy) * sq, rowB: p.a * sq, base: IN ? (p.y - o.cy) * sq : (p.y - o.cy) * sq - p.a * sq - 6 }));
    return { gs, rx: o.rx, ry: o.ry * sq, n: o.n, sq, lab: [o.lab[0] - o.cx, (o.lab[1] - o.cy) * sq] };
  });
  const place = (ns, nrow = 1) => {   // rows of networks (one row for a few), each row centred between the walls, the rows centred in the height under the subnet
    const per = Math.ceil(ns.length / nrow), rows = []; for (let i = 0; i < ns.length; i += per) rows.push(ns.slice(i, i + per));
    const T = hz + 4 + NH / 2, hs = rows.map((r) => Math.max(...r.map((q) => 2 * q.ry))), Ht = hs.reduce((t, h) => t + h, 0) + (rows.length - 1) * (NEST.GAP + NH), out = [];
    let y = (T + bot) / 2 - Ht / 2;
    rows.forEach((r, ri) => {
      const cy = y + hs[ri] / 2, Wt = r.reduce((t, q) => t + 2 * q.rx, 0) + NEST.GAP * (r.length - 1); let x = (bl + br) / 2 - Wt / 2;
      for (const q of r) { const cx = x + q.rx; x += 2 * q.rx + NEST.GAP; out.push({ ...q, cx, cy, lab: [cx + q.lab[0], cy + q.lab[1]] }); }
      y += hs[ri] + NEST.GAP + NH;
    });
    return out;
  };
  let boxed = boxes;
  const clear = (n, K = 360) => {
    const { cx, cy, rx, ry, n: en } = n, [lx, ly] = n.lab;   // the subnet's block: on the ring's line (its top, or slid along the top arc)
    if (cx - rx < L || cx + rx > R || cy + ry > bot || ly - NH / 2 < hz + 4 || lx - NW / 2 < 8 || lx + NW / 2 > W - 8) return false;
    for (const b of boxed) {
      const l = b.l - M, r = b.r + M, t = b.t - M, bb = b.b + M;
      if (r <= cx - rx || l >= cx + rx || bb <= cy - ry || t >= cy + ry) continue;   // review SHOULD 2: a box off the ring's bounds cannot meet it
      for (let k = 0; k < K; k++) { const [x, y] = ringPt(cx, cy, rx, ry, en, k / K * 2 * Math.PI); if (x > l && x < r && y > t && y < bb) return false; }
      for (const x of [b.l, b.r]) for (const y of [Math.max(b.t, -1e5), Math.min(b.b, 1e5)]) if (Math.abs((x - cx) / rx) ** en + Math.abs((y - cy) / ry) ** en <= 1) return false;
      if (lx - NW / 2 < b.r && b.l < lx + NW / 2 && ly - NH / 2 < b.b && b.t < ly + NH / 2) return false;
    }
    return true;
  };
  // the largest size k that keeps every ring clear, for each flatness (and row count): the largest groups win, then the fuller scene.
  // Found in a few packings: each packed shape is scaled (no new packing) to the most that stays clear, and k follows that (secant)
  const n = Math.max(1, ...nets.map((w) => w.groups.length)), N = nets.length, opts = [];
  const fw = Math.max(1, br - bl), fh = Math.max(1, bot - hz - 4 - NH / 2), sq0 = NEST.SQS.reduce((b, q) => (Math.abs(q - fh / fw) < Math.abs(b - fh / fw) ? q : b));   // the free scene's own shape
  const sqs = NEST.SQS.filter((q) => Math.abs(q - sq0) < .051); let nrs = PACK === 'rows' ? Array.from({ length: Math.min(4, Math.ceil(Math.sqrt(n)) + 1) }, (_, i) => i + 1).filter((r) => r <= n) : [1];
  for (const sq of sqs) for (const nr of nrs) opts.push([sq, nr]);
  const fitS = (ns, nw) => {          // the largest scale of these shapes (about their middles) that stays clear: 0 when none
    const at = (f) => place(ns.map((q) => ({ ...q, rx: q.rx * f, ry: q.ry * f, lab: [q.lab[0] * f, q.lab[1] * f] })), nw).every((q) => clear(q, 96));   // coarse here; the pick is checked at 360
    let lo = 0, hi = 8; for (let it = 0; it < 14; it++) { const mid = (lo + hi) / 2; if (at(mid)) lo = mid; else hi = mid; }
    return lo;
  };
  const kTop = Math.min(190, 1.25 * Math.sqrt(fw * fh / (Math.PI * nets.reduce((t, w) => t + w.groups.reduce((u, g) => u + g.m, 0), 0) * NEST.SQS[0])));   // rings alone could not be bigger than the scene
  const hk = `${PACK}|${W}|${hz}|${bot}|${bl}|${br}|${nets.map((w) => w.groups.length).join(',')}`;
  const solve = () => {
    let top = null;
    for (const [sq, nr] of opts) {
      let nw = 1;   // the rows of networks: the count that lets this packing grow most
      if (N > 1) { const ns0 = shape(24, sq, nr); let s0 = fitS(ns0, 1); for (let r = 2; r <= Math.ceil(Math.sqrt(N)); r++) { const sr = fitS(ns0, r); if (sr > s0) { s0 = sr; nw = r; } } }
      // a fixed ladder of sizes (the packing jumps as sizes change, so no root finder), then halve the gap above the biggest that fits
      let best = 0, above = 0;
      const h = hint.get(`${hk}|${sq}|${nr}`), kS = h ? Math.min(kTop, h * 1.1) : kTop;   // warm: near the size this layout had a device ago
      for (let k = kS; k >= 3; k *= .82) { if (fitS(shape(k, sq, nr), nw) >= 1) { best = k; break; } above = k; }
      if (best === kS && kS < kTop) for (let k = kS / .82; ; k /= .82) { if (k > kTop || fitS(shape(Math.min(k, kTop), sq, nr), nw) < 1) { above = Math.min(k, kTop); break; } best = k; }   // still fits: grow
      if (best && above) for (let it = 0; it < 5; it++) { const mid = (best + above) / 2; if (fitS(shape(mid, sq, nr), nw) >= 1) best = mid; else above = mid; }
      if (best) { if (hint.size > 64) hint.clear(); hint.set(`${hk}|${sq}|${nr}`, best); }
      if (!best && fitS(shape(2, sq, nr), nw) >= 1) best = 2;
      if (!best) continue;
      let ns = place(shape(best, sq, nr), nw);
      for (let t = 0; t < 8 && !ns.every((q) => clear(q, 360)); t++) { best *= .97; ns = place(shape(best, sq, nr), nw); }
      if (!ns.every((q) => clear(q, 360))) continue;
      const area = ns.reduce((t, q) => t + nestArea(q.rx, q.ry, q.n), 0);
      if (!top || best > top.k * 1.01 || (best > top.k * .99 && area > top.area)) top = { k: best, ns, area, nr, nw };
    }
    return top;
  };
  let pick = solve();
  if (!pick && PACK !== 'rows' && !IN) { PACK = 'rows'; nrs = Array.from({ length: Math.min(4, Math.ceil(Math.sqrt(n)) + 1) }, (_, i) => i + 1).filter((r) => r <= n); opts.length = 0; for (const sq of sqs) for (const nr of nrs) opts.push([sq, nr]); pick = solve(); }   // no circle fits clear: rows, which pack names tighter
  if (!pick) { boxed = []; pick = solve(); }   // no room clear of every box (a tiny host): still under the horizon, over the floor, inside the host
  if (!pick) pick = { k: 2, nr: 1, ns: place(shape(2, NEST.SQS[0], 1), Math.ceil(Math.sqrt(N))) };
  else pick.ns = place(shape(pick.k, pick.ns[0].sq, pick.nr, true), pick.nw);   // the rings grown into their room (the outline and the subnet as found)
  return { u: pick.k, cols: pick.nr, pack: PACK, nets: pick.ns.map((q) => ({ cx: q.cx, cy: q.cy, rx: q.rx, ry: q.ry, n: q.n, sq: q.sq, lab: q.lab,
    groups: q.gs.map((g) => ({ ...g, x: q.cx + g.x, y: q.cy + g.y, base: q.cy + g.base })) })) };
}
