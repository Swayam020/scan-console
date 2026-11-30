// dash/atlas/key.js: "What each mark means", one small collapsible key of the marks the night landscape (scene.js) draws.
// UI tonight item 5 (Swayam 29 Nov, real-scan test: "a small place where it shows what icons represent what"). One component for
// Live, the Network map and Internet-facing. Its words are the ones the pages' own lines already use (dash/atlas/main.js,
// pages/map.js). It is static: no data, no counts (those lines count). It is a native <details>, so a click, Enter or Space opens it,
// and the open or shut state is kept for the next page.
//   mountKey(host, { height, news, inet, up, cls }) -> { el, destroy() }
//     height 'beam' (a beam over critical and high) | 'pole' (every light on a pole, taller = worse) | 'plane' (the Atlas plane, Live and the
//     map since 29 Nov: a beam over each light with a problem, taller = worse)
//     news   true: the aqua ring row (news in the last minute of a live run)
//     inet   true: the gold line row (devices on approved public addresses)
//     up     true: the panel opens above its button (a key strip at the foot of a page)
//     busy   true: the pulsing ring row (Live: a device the running step is checking now; feat/ui-live3)
//     ring   true: the big aqua ring row (Live: its size is how far the step or the scan is; pen item 5, 29 Nov: the card no longer says it)
//     guess  true: the dashed area row (NEXT 299 C: the guessed groups' "Partially identified" ring, its caption the model's GUESS_CAPTION)
const OPEN = 'sc-mark-key-open';
const C = { crit: 'var(--d3-crit, #FF4B3E)', high: 'var(--d3-high, #FF8B22)', med: 'var(--d3-med, #FFC63B)', low: 'var(--d3-low, #7DB4FF)',
  none: 'var(--d3-none, #3BD996)', frag: 'var(--d3-frag, #B49BFF)', live: 'var(--d3-live, #6FF3E0)', inet: 'var(--d3-inet, #FFC56E)', wait: 'var(--d3-wait, #B6C1E0)', unknown: 'var(--d3-unknown, #B3ACA2)', possible: 'var(--steel, #B4BFCC)' };
const svg = (body) => `<svg viewBox="0 0 22 22" width="22" height="22" aria-hidden="true" focusable="false">${body}</svg>`;
const glow = (c) => `<circle cx="11" cy="14" r="6" fill="${c}" opacity=".35"/>`;
const ICON = {
  beam: svg(`<rect x="10" y="1" width="2" height="12" fill="${C.crit}" opacity=".8"/>${glow(C.crit)}<circle cx="11" cy="14" r="2.4" fill="#fff"/>`),
  pole: svg(`<rect x="10" y="9" width="2" height="12" fill="${C.high}" opacity=".7"/><circle cx="11" cy="8" r="6" fill="${C.high}" opacity=".35"/><circle cx="11" cy="8" r="2.4" fill="#fff"/>`),
  core: svg(`<circle cx="6" cy="11" r="5" fill="${C.med}" opacity=".35"/><circle cx="6" cy="11" r="2.3" fill="#fff"/><circle cx="16" cy="11" r="5" fill="${C.med}" opacity=".2"/><circle cx="16" cy="11" r="2.3" fill="none" stroke="#fff" stroke-width="1.2"/>`),
  wait: svg(`<circle cx="11" cy="11" r="2.8" fill="${C.wait}" opacity=".6"/>`),
  unchecked: svg(`<circle cx="11" cy="11" r="3.6" fill="none" stroke="${C.wait}" stroke-width="1.3" opacity=".8"/>`),
  fragile: svg(`<circle cx="11" cy="11" r="4.6" fill="none" stroke="${C.frag}" stroke-width="1.3" stroke-dasharray="2 2"/>`),
  news: svg(`<circle cx="11" cy="11" r="7" fill="none" stroke="${C.live}" stroke-width="1.6"/><circle cx="11" cy="11" r="2.2" fill="#fff"/>`),
  inet: svg(`<path d="M2 18 L20 4" stroke="${C.inet}" stroke-width="1.6" stroke-linecap="round"/>`),
  busy: svg(`<circle cx="11" cy="11" r="4.5" fill="none" stroke="${C.live}" stroke-width="1.4" opacity=".9"/><circle cx="11" cy="11" r="8.5" fill="none" stroke="${C.live}" stroke-width="1.2" opacity=".4"/>`),
  guess: svg(`<circle cx="11" cy="11" r="8.5" fill="none" stroke="${C.live}" stroke-width="1.2" stroke-dasharray="3 2.4" opacity=".8"/><circle cx="8" cy="10" r="1.6" fill="#fff"/><circle cx="14" cy="12" r="1.6" fill="#fff"/>`),
  picked: svg(`<circle cx="11" cy="11" r="7.5" fill="none" stroke="#fff" stroke-width="1.6"/><circle cx="11" cy="11" r="2.2" fill="#fff"/>`),
};
const LEVELS = [['crit', 'Critical'], ['high', 'High'], ['med', 'Medium'], ['low', 'Low'], ['unknown', 'A match with no score'], ['possible', 'Possible matches: check first'], ['none', 'Nothing found (we cannot see inside the device)']];   // b9 S5 (pen 29 Nov): possible-only has its own steel mark

/** The key's rows as HTML (no data in it: every string is fixed here). */
export function keyRows({ height = 'beam', news = false, inet = false, busy = false, ring = false, guess = false } = {}) {
  const row = (icon, words) => `<li><span class="mk-i">${ICON[icon]}</span><span>${words}</span></li>`;
  return `<li class="mk-lv"><span class="mk-t">Light colour: its worst problem</span><span class="mk-cs">${LEVELS.map(([k, w]) => `<span class="mk-c"><i style="background:${C[k]}"></i>${w}</span>`).join('')}</span></li>
    ${height === 'pole' ? row('pole', 'Taller light = worse problem.') : height === 'plane' ? row('beam', 'A beam over the light: the taller, the worse its problem.') : row('beam', 'A beam over the light: critical (tall) or high (short).')}
    ${row('core', 'A white centre: confirmed. A hollow centre: not confirmed.')}
    ${row('wait', 'Grey: found, still being checked.')}
    ${row('unchecked', 'Grey rings: not checked for known vulnerabilities.')}
    ${row('fragile', 'Dashed rings: fragile devices, left alone.')}
    ${news ? row('news', 'Aqua rings: news in the last minute.') : ''}
    ${busy ? row('busy', 'A pulsing ring: being checked now.') : ''}
    ${ring ? row('news', 'The big aqua ring: how far the running step, or the whole scan, has come.') : ''}
    ${guess ? row('guess', "Dashed area: partially identified. Type read from the network card's maker, its open ports or an earlier scan, not confirmed.") : ''}
    ${inet ? row('inet', 'Gold line = a device on a public address you approved.') : ''}
    ${row('picked', 'A white ring: the device you selected or point at.')}`;
}

export function mountKey(host, opt = {}) {
  if (!document.getElementById('mk-css')) {
    const l = document.createElement('link'); l.id = 'mk-css'; l.rel = 'stylesheet'; l.href = new URL('./key.css', import.meta.url).href; document.head.appendChild(l);
  }
  const el = document.createElement('details');
  el.className = `mk${opt.up ? ' up' : ''}${opt.cls ? ` ${opt.cls}` : ''}`;
  el.innerHTML = `<summary><span class="mk-dots" aria-hidden="true"><i style="background:${C.crit}"></i><i style="background:${C.med}"></i><i class="ring"></i></span>What each mark means</summary>
    <div class="mk-panel"><ul>${keyRows(opt)}</ul></div>`;
  try { el.open = localStorage.getItem(OPEN) === '1'; } catch { /* no storage: shut */ }
  const onToggle = () => { try { localStorage.setItem(OPEN, el.open ? '1' : '0'); } catch { /* no storage */ } };
  const onKey = (e) => { if (e.key === 'Escape' && el.open) { e.stopPropagation(); el.open = false; el.querySelector('summary').focus(); } };   // review 65f25428 nit 4
  el.addEventListener('toggle', onToggle); el.addEventListener('keydown', onKey);
  host.appendChild(el);
  return { el, destroy() { el.removeEventListener('toggle', onToggle); el.removeEventListener('keydown', onKey); el.remove(); } };
}
