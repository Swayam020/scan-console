// The Scan page's backdrop (UI polish item 2, A Horizon, Swayam's pick 28 Nov): the Live page's night landscape, empty. A slow sonar
// wave rolls out from a quiet point on the horizon across the dotted ground; the stars twinkle and the aurora drifts. Decoration only:
// before the click nothing is known about the network, so it draws no device, number or address, and it reads no scan state. The page
// says how fast it moves (set(fast): "Checking this machine's network" rolls faster and brighter) and removes it on leaving.
// At most 24 frames a second; one still frame for "reduce motion"; nothing while the tab is hidden; and on the start screen it
// comes to rest (a still frame) after REST_MS, so an idle tab left open never keeps a core busy beside a scan (review SHOULD 2).
// Loaded on its own (page.js
// imports it lazily), so a broken backdrop can never take the Scan page or its button down.
const LIVE = '#6FF3E0', REST_MS = 60000, FRAME_MS = 1000 / 24;   // Live's own idle rate (dash/atlas ALIVE_MS)
const HOR = 330, CAM = 300, FOC = 760, CH = 250, SRC = [0, 2600];
const rgba = (h, a) => { const n = parseInt(h.slice(1), 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; };
const LEVELS = 24, BUCKETS = Array.from({ length: LEVELS * 2 }, () => []);
const FILLS = BUCKETS.map((_, i) => (i < LEVELS ? `rgba(140,165,230,${(i / (LEVELS - 1)) * .9})` : rgba(LIVE, (i - LEVELS) / (LEVELS - 1))));

export function mountHorizon(host) {
  const cv = document.createElement('canvas');
  cv.className = 'sc-horizon'; cv.setAttribute('aria-hidden', 'true');
  host.prepend(cv);
  const g = cv.getContext('2d'), rm = window.matchMedia?.('(prefers-reduced-motion: reduce)');
  let W = 0, H = 0, fast = false, raf = 0, last = 0, gone = false, sky = null, restAt = performance.now() + REST_MS;
  const t0 = performance.now();

  function size() {
    // at most one canvas pixel per CSS pixel (pen 29 Nov): a soft background loses nothing a screen shows, and on a dpr-2 screen
    // it paints a quarter of the pixels (whole-browser CPU measured: /data/agentic/ui-polish/item2/cpu/)
    const r = cv.getBoundingClientRect(), dpr = Math.min(1, window.devicePixelRatio || 1);
    W = Math.max(1, Math.round(r.width)); H = Math.max(1, Math.round(r.height));
    if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) { cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); }
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    // the sky does not move: drawn once per size into its own canvas, then copied each frame (kept while the size holds:
    // set() comes once a second while checking, fix-round SHOULD)
    if (sky && sky.width === cv.width && sky.height === cv.height) return;
    sky = document.createElement('canvas'); sky.width = cv.width; sky.height = cv.height;
    const k = sky.getContext('2d'), cx = W / 2; k.setTransform(dpr, 0, 0, dpr, 0, 0);
    const bg = k.createLinearGradient(0, 0, 0, H); bg.addColorStop(0, '#03050B'); bg.addColorStop(Math.min(1, (HOR + 12) / H), '#071028');
    bg.addColorStop(Math.min(1, (HOR + 138) / H), '#0B1736'); bg.addColorStop(1, '#060A18'); k.fillStyle = bg; k.fillRect(0, 0, W, H);
    const sk = k.createRadialGradient(cx, HOR + 40, 40, cx, HOR + 40, 900); sk.addColorStop(0, 'rgba(60,110,190,.30)'); sk.addColorStop(.45, 'rgba(30,50,110,.12)'); sk.addColorStop(1, 'rgba(0,0,0,0)');
    k.fillStyle = sk; k.fillRect(0, 0, W, H);
  }
  function draw(t) {
    const cx = W / 2, prj = (x, z) => { const s = FOC / (z + CAM); return [cx + x * s, HOR + CH * s, s]; };
    g.save(); g.setTransform(1, 0, 0, 1, 0, 0); g.drawImage(sky, 0, 0); g.restore();
    for (let i = 0; i < 170; i++) {                          // the stars, twinkling
      const x = (i * 197.3) % W, y = (i * 83.7) % (HOR - 20), tw = .5 + .5 * Math.sin(t * 1.3 + i * 1.7), p = i % 11 === 0 ? 2 : 1;
      g.fillStyle = `rgba(220,230,255,${(0.10 + (i % 7) * 0.04) * (0.6 + 0.4 * tw)})`; g.fillRect(x, y, p, p);
    }
    const k = fast ? 1.6 : 1;                                 // the aurora, drifting
    for (let b = 0; b < 3; b++) {
      g.beginPath();
      for (let x = 0; x <= W; x += 12) { const y = HOR - 70 - b * 26 + 18 * Math.sin(x / 230 + t * .25 + b) + 10 * Math.sin(x / 97 - t * .4 + b * 2); if (x) g.lineTo(x, y); else g.moveTo(x, y); }
      g.lineTo(W, HOR + 10); g.lineTo(0, HOR + 10); g.closePath();
      const au = g.createLinearGradient(0, HOR - 150, 0, HOR + 10); au.addColorStop(0, rgba(LIVE, 0)); au.addColorStop(.55, rgba(LIVE, .05 * k)); au.addColorStop(.8, 'rgba(169,155,255,.03)'); au.addColorStop(1, 'rgba(169,155,255,0)');
      g.fillStyle = au; g.fill();
    }
    // the dotted ground drifting toward you; a wave rolls out from the point on the horizon every 4.5 s (2.2 s while checking)
    const drift = (t * (fast ? 60 : 22)) % 34, per = fast ? 2.2 : 4.5, rings = [0, 1, 2, 3].map((j) => ((t / per) + j / 4) % 1);
    // about 9,000 dots: each goes into one of 2 x 24 colour buckets, and each bucket is filled once (one colour change per
    // bucket, not per dot); rows past 4,600 are left out (under 4% light, nearly invisible)
    const ring = rings.map((ph) => [ph * 3100, 150 + ph * 120, Math.pow(1 - ph, .6)]);
    for (const b of BUCKETS) b.length = 0;
    for (let z = 4600; z >= -60; z -= (z > 2400 ? 68 : 34)) {
      const step = z > 2400 ? 68 : 34, zz = z - drift; if (zz < -100) continue;
      const s = FOC / (zz + CAM), sy = HOR + CH * s; if (sy > H + 5) continue;
      const reach = (W / 2 + 10) / s, x0 = Math.ceil(-reach / step) * step, f = Math.max(0, 1 - zz / 5600), dz = zz - SRC[1];
      for (let x = x0; x <= reach; x += step) {
        const d = Math.sqrt((x - SRC[0]) * (x - SRC[0]) + dz * dz);
        let lit = 0; for (const [R, w, fade] of ring) { const v = (1 - Math.abs(d - R) / w) * fade; if (v > lit) lit = v; }
        const a = (0.16 + lit * .95) * Math.max(f, lit * .8), r = Math.max(.9, 2.3 * s * (1 + lit * 1.2));
        const q = Math.min(LEVELS - 1, Math.round(a * (LEVELS - 1))); if (q <= 0) continue;
        BUCKETS[(lit > .05 ? LEVELS : 0) + q].push(cx + x * s - r / 2, sy - r / 2, r);
      }
    }
    for (let i = 0; i < BUCKETS.length; i++) {
      const b = BUCKETS[i]; if (!b.length) continue;
      g.fillStyle = FILLS[i]; g.beginPath(); for (let j = 0; j < b.length; j += 3) g.rect(b[j], b[j + 1], b[j + 2], b[j + 2]); g.fill();
    }
    const [bx, by, bs] = prj(SRC[0], SRC[1]);                 // the point the wave rolls from: a quiet glow, never a device
    const gl = g.createRadialGradient(bx, by, 0, bx, by, Math.max(1, 120 * bs)); gl.addColorStop(0, rgba(LIVE, .45)); gl.addColorStop(1, rgba(LIVE, 0));
    g.fillStyle = gl; g.beginPath(); g.arc(bx, by, 60, 0, 7); g.fill();
    const fg = g.createLinearGradient(0, H - 220, 0, H); fg.addColorStop(0, 'rgba(4,6,13,0)'); fg.addColorStop(1, 'rgba(4,6,13,.85)'); g.fillStyle = fg; g.fillRect(0, H - 220, W, 220);
  }
  const moving = () => !gone && !rm?.matches && !document.hidden && (fast || performance.now() < restAt);
  function frame(now) {
    raf = 0;
    if (!moving()) return;
    if (now - last >= FRAME_MS) { last = now; draw((now - t0) / 1000); }
    raf = requestAnimationFrame(frame);
  }
  function wake() { size(); if (!moving()) { if (!gone) draw(0); return; } if (!raf) raf = requestAnimationFrame(frame); }
  const ro = window.ResizeObserver ? new ResizeObserver(() => { size(); if (!moving() && !gone) draw(0); }) : null;
  ro?.observe(cv);
  const onVis = () => wake();
  document.addEventListener('visibilitychange', onVis);
  rm?.addEventListener?.('change', wake);
  wake();
  return {
    set(on) { if (Boolean(on) !== fast) restAt = performance.now() + REST_MS; fast = Boolean(on); wake(); },
    destroy() { gone = true; cancelAnimationFrame(raf); raf = 0; ro?.disconnect(); document.removeEventListener('visibilitychange', onVis); rm?.removeEventListener?.('change', wake); cv.remove(); },
  };
}
