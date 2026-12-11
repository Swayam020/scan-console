// dash/atlas/main.js: Live as a night landscape (design 3, "Atlas"; frame 2-live.png). The contract of every dash version:
//   mount(el, feed, ctx) -> { destroy(), highlight(id|null), screenPosition(id) -> [x, y] | null }
// The landscape itself (lights, districts, the 2D twin, pointer and keyboard) is ./scene.js, shared with the Network map. This file
// draws Live's own words: the step card, the step strip and the empty line. Data: only `feed` and `ctx.model`; the districts are the
// detected networks (model.networksOf); the share is the feed's own estimate (state.progress), labelled as one. The feed gives
// pages no step share, rate or time left, so none is drawn. It repaints at most once per 250 ms, and only when the feed changes.
import { createScene } from './scene.js';
import { mountKey } from './key.js';
import { CHECKING } from '../../pages/unconfirmed.js';
import { UNCONF, END_UNCONF, STEP_UNCONF } from '../../pages/unconfirmed.js';   // NEXT 217: the one stop word (the line above is pinned)
import { WHY_UNCONF, WHY_STOPPING, CHECKING_WHY } from '../../pages/unconfirmed.js';   // NEXT 251 follow-up: a held Stop's why for the scene
import { inetWord } from '../../pages/inetcard.js';
// NEXT 351: a step the site's settings leave out (scanengine/area_words.py CONFIGURED_OFF's keys, the stage's whole reason; the
// owner's view only: the LAN view sends no stages) reads "not part of this scan", never "skipped" (tests/test_next351_nosiem_words.py)
const CONFIGURED_OFF = ['site has no SIEM configured', 'fragile mode leave-alone: this site leaves every device judged fragile alone'];
import { POV_HTML, wirePov } from './pov.js';
const STEP_SHORT = { discover: 'Find devices', ports: 'Open ports', versions: 'Services', smb: 'File sharing', web: 'Web pages', tls: 'Encryption',
  ssh: 'Remote sign-in', wazuh: 'Monitoring', vulns: 'Known CVEs', analyse: 'Findings', analyst: 'Notes', report: 'Report' };   // no score is shown: 'Findings' (rehearsal Q6)
const BIG = { 'at-big': 104, 'at-big md': 76, 'at-big sm': 54 };
const LEVEL_WORD = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };
// NEXT 509 (D6): "left alone" is every fragile light; a fragile light with a finding also counts in the worst-problem headline.
// One wording, used by the number's note, so the two numbers are never read as one count.
const FRAGILE_SPLIT = (n, withFinding) => `${n} fragile device${n === 1 ? '' : 's'} left alone on purpose: ${withFinding} with a finding, counted at that level above; ${n - withFinding} with no finding.`;

export function mount(el, feed, ctx) {
  const M = ctx.model, esc = M.esc;
  if (!document.getElementById('atlas-css')) {
    const l = document.createElement('link'); l.id = 'atlas-css'; l.rel = 'stylesheet'; l.href = new URL('./style.css', import.meta.url).href; document.head.appendChild(l);
  }
  const css = getComputedStyle(document.documentElement), tok = (n, f) => css.getPropertyValue(n).trim() || f;

  // ---------- DOM ----------
  el.innerHTML = '';
  const root = document.createElement('div'); root.className = 'at plane';
  root.innerHTML = `
    <canvas class="at-scene" tabindex="0" role="application" aria-roledescription="network landscape"
      aria-label="Your network as a landscape of light: each light is a device, coloured by its worst level. Arrow keys move between devices, Enter opens a device. Drag to turn the view; plus and minus zoom, the brackets turn it, 0 goes back. The 2D twin shows the same devices top-down."></canvas>
    <div class="at-grain" aria-hidden="true"></div>
    <div class="at-labs" aria-hidden="true"></div>
    <div class="at-empty" hidden></div>
    <section class="at-hud at-step" aria-label="Where the scan is">
      <div class="at-pill"><i></i><span></span></div>
      <h2 class="at-ttl"></h2>
      <div class="at-big"></div>
      <p class="at-sub"></p>
      <div class="at-count" hidden aria-live="polite"><p><b></b> <span></span></p><i class="at-bar"><i></i></i></div>
      <div class="at-key"></div>
      <p class="at-stub" hidden></p>
    </section>
    <section class="at-hud at-steps" aria-label="The steps of this scan" hidden><ol></ol></section>
    ${POV_HTML}
    <section class="at-hud at-twin" aria-label="2D twin"><div class="at-twin-h"><h2>2D twin</h2><span>same devices, top-down</span></div><div class="at-twin-b"></div></section>
    <div class="at-live" role="status" aria-live="polite" aria-atomic="true"></div>`;
  el.appendChild(root);
  const empty = root.querySelector('.at-empty'), povBar = wirePov(root), pov = povBar.pov;
  const hud = { pill: root.querySelector('.at-pill'), pillText: root.querySelector('.at-pill span'), ttl: root.querySelector('.at-ttl'), sub: root.querySelector('.at-sub'),
    key: root.querySelector('.at-key'), count: root.querySelector('.at-count'), stub: root.querySelector('.at-stub'), steps: root.querySelector('.at-steps'), stepList: root.querySelector('.at-steps ol'), twin: root.querySelector('.at-twin-b') };
  // UI tonight item 5 (ui-2 key.js 029e3311): "What each mark means", shut by default, at the foot of the step card; busy: the pulse row
  const markKey = mountKey(root.querySelector('.at-step'), { height: 'plane', news: true, inet: true, busy: true, ring: true, guess: true, cls: 'at-mk' });
  // pen 29 Nov (final 3/3, his ~1366x768 window): open, the key lies beside the card with its foot level with the button and grows
  // upward; .at clips at the scene's top (under the header), so its height is capped to the room above the button (it scrolls inside)
  const keyRoom = () => { const k = markKey.el; if (!k.open) return; const room = Math.floor(k.getBoundingClientRect().bottom - root.getBoundingClientRect().top - 12);
    const v = `${Math.max(160, room)}px`; if (k.style.getPropertyValue('--mk-room') !== v) k.style.setProperty('--mk-room', v); };
  markKey.el.addEventListener('toggle', keyRoom); window.addEventListener('resize', keyRoom);
  // NEXT 214 (ui-2 final3 review SHOULD 2): the view toolbar and the zoom note sit over the twin and the step strip by their measured
  // heights (as the map's --mp-foot), not fixed offsets that a taller strip or twin would run under; unset (0 or hidden): the CSS default
  const hudRoom = () => { for (const [k, e] of [['--at-twin-h', root.querySelector('.at-twin')], ['--at-steps-h', hud.steps]]) {
    const h = e && !e.hidden ? e.offsetHeight : 0, v = h ? `${h}px` : ''; if (root.style.getPropertyValue(k) !== v) { if (v) root.style.setProperty(k, v); else root.style.removeProperty(k); } } };
  const hudRO = typeof ResizeObserver === 'function' ? new ResizeObserver(hudRoom) : null;
  for (const e of [root.querySelector('.at-twin'), hud.steps]) hudRO?.observe(e, { box: 'border-box' }); hudRoom();   // its padding too
  const gateText = root.querySelector('.at-big');           // the share (live) or the device count (ended): the one big word
  const set = (node, html) => { if (node.dataset.h !== html) { node.innerHTML = html; node.dataset.h = html; } };
  const fmt = (n) => Number(n).toLocaleString('en-IN');

  // ---------- the fit check: the big word takes the largest size that fits its slot ----------
  const mctx = document.createElement('canvas').getContext('2d');
  const measure = (word, c) => { mctx.font = `400 ${BIG[c]}px ${tok('--d3-disp', 'Georgia, serif')}`; return mctx.measureText(word).width; };
  function fitBig(word, ended = false) {
    const room = gateText.clientWidth || 316;
    const wcls = (Object.keys(BIG).find((c) => measure(word, c) <= room) || 'at-big sm') + (ended ? ' ended' : '');
    if (gateText.className !== wcls) gateText.className = wcls;
    if (gateText.textContent !== word) { gateText.textContent = word; delete gateText.dataset.h; }   // item 9: the dash's html cache (set) is stale now
  }

  // ---------- the words: the empty line, the step card, the step strip ----------
  function emptyLine() {                                  // nothing drawn yet: the scene says why
    const s = feed.state, isLive = s.phase.live, ended = !isLive && s.run.state !== 'idle', noDevs = ended && M.totals(s).devices == null;
    empty.hidden = sc.recs().size > 0;
    pov.hidden = !sc.recs().size;                          // UI polish item 3: the view controls once there is something to look at
    const halting = Boolean(ctx.stopFailed?.() || ctx.stopping?.());   // SAFETY T07: no "looking" line while the Stop says it is stopping or not confirmed
    if (!sc.recs().size) set(empty, `<p>${isLive && !halting ? 'Looking for devices. Each one shows here as it answers.' : isLive ? 'None found yet in this scan.' : noDevs ? (halting || checkingSlot() ? 'Not checked yet' : 'Not checked in this scan') : halting || checkingSlot() ? 'None found yet in this scan.' : 'None found'}</p>`);   // MUST-2: a stop out is no end
  }
  // NEXT 162: true while the frame's slot has not answered its first read (fails closed only where the frame passes slotRead)
  const checkingSlot = () => typeof ctx.slotRead === 'function' && !ctx.slotRead();
  // feat/ui-live3 (Swayam 29 Nov, items 2+3): the running stage's live count under the step's estimate, from the files the engine
  // writes as it goes (feed.state.liveStep, app/livestep.py): counts of what landed, never a guess, so no "about". Shown only while the
  // scan is live with no Stop out, not confirmed or unread (SAFETY: the held words stay the Stop's own); the number counts up eased
  const COUNT_WORDS = {
    discover: (c) => [c.of != null ? `${fmt(c.done)} of ${fmt(c.of)}` : fmt(c.done), `${c.of != null ? M.pl(c.of, 'device', 'devices').replace(/^[\d,]+ /, '') : M.pl(c.done, 'device', 'devices').replace(/^[\d,]+ /, '')} checked so far`],
    ports: (c) => [fmt(c.ports), `open ${c.ports === 1 ? 'port' : 'ports'} found so far${c.of ? `, on ${fmt(c.done)} of ${fmt(c.of)} devices` : ''}`],
    versions: (c) => [c.of != null ? `${fmt(c.done)} of ${fmt(c.of)}` : fmt(c.done), "devices' services read so far"],
  };
  let shownNum = null, numRaf = 0;
  function liveCount(c) {
    const box = hud.count;
    if (!box) return;
    // ports: the port tool may print its lines only at its end, so a 0 shows nothing (never "0 found" while it is still looking)
    if (!c || (c.stage === 'ports' ? !c.ports : c.done == null)) { box.hidden = true; shownNum = null; cancelAnimationFrame(numRaf); numRaf = 0; return; }
    const [big, words] = COUNT_WORDS[c.stage](c), target = c.stage === 'ports' ? c.ports : c.done, share = c.of ? c.done / c.of : null;
    box.hidden = false;
    set(box.querySelector('span'), esc(words));
    box.querySelector('.at-bar').hidden = share == null;
    if (share != null) box.querySelector('.at-bar i').style.width = `${(Math.max(0, Math.min(1, share)) * 100).toFixed(1)}%`;   // CSS eases it
    const b = box.querySelector('b'), from = shownNum ?? target, still = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    shownNum = target; cancelAnimationFrame(numRaf); numRaf = 0;
    if (from === target || still) { set(b, esc(big)); return; }
    const t0 = performance.now(), rest = big.replace(/^[\d,]+/, '');
    const step = (now) => { const p = Math.min(1, (now - t0) / 600), v = Math.round(from + (target - from) * (1 - (1 - p) ** 3)); set(b, esc(p < 1 ? `${fmt(v)}${rest}` : big)); numRaf = p < 1 ? requestAnimationFrame(step) : 0; };
    numRaf = requestAnimationFrame(step);
  }
  function stepCard() {
    const s = feed.state, isLive = s.phase.live, ended = !isLive && s.run.state !== 'idle', rs = s.run.state;
    const t = M.totals(s), n = t.devices;
    const noDevs = ended && M.totals(s).devices == null;    // the run never listed devices: every empty word reads "not checked", never "None"
    const endWord = { done: 'Finished', stopped: 'Stopped', partial: 'Finished, partly', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Not read' }[rs] || 'Ended';
    // SAFETY T07 (pen ruling 2 on T06b): while the Stop says the scan did not confirm it stopped, the card says so too, never "Scan stopped"
    // (the feed can read stopped while the tools run on); the one source is the Stop's own line (frame.js's stopFailed, loopback only)
    const unconfirmed = Boolean(ctx.stopFailed?.()), halting = !unconfirmed && Boolean(ctx.stopping?.());   // halting: rehearsal Q6, the Stop's stopping lines
    // SAFETY NEXT 162 (pen 23:1x, ui-3's Phase F): before the first slot read answers, an unread slot is not "no failed stop": the
    // card says "Checking…" (r6's CHECKING, as the bar), never Finished, Stopped or "Scan complete"; the frame passes slotRead (LAN: true)
    const checking = !unconfirmed && !halting && checkingSlot();
    hud.pill.classList.toggle('on', isLive && !unconfirmed && !halting && !checking); hud.pill.classList.toggle('bad', unconfirmed); hud.pill.classList.toggle('warn', halting);
    set(hud.pillText, esc(unconfirmed ? END_UNCONF : halting ? 'Stopping' : checking ? CHECKING : isLive ? (s.phase.total ? `Live, step ${s.phase.step} of ${s.phase.total}` : 'Live') : ended ? endWord : 'Waiting to start'));
    set(hud.ttl, esc(unconfirmed ? UNCONF : halting ? 'Stopping, finishing what was found' : checking ? CHECKING : M.clientPhase(s)));
    gateText.hidden = !isLive && !ended;
    if (isLive) fitBig(s.progressKnown === false ? 'Scanning' : `${Math.round(Math.max(0, Math.min(1, s.progress)) * 100)}%`);
    // demo walk 30 Nov item 9 (pen): the dash alone (a 104 px display dash: a thin line over an empty slot) carries its reason right
    // under it, in the empty states' style (a small dash, the line below it); the sub line then says nothing more
    const dash = ended && !n && (noDevs || halting || unconfirmed || checking);
    const dashWhy = noDevs ? (halting || unconfirmed || checking ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : 'No devices yet.';
    if (dash) { const html = `<span class="at-dash">—</span><small class="at-why">${esc(dashWhy)}</small>`; if (gateText.className !== 'at-big sm ended nc') gateText.className = 'at-big sm ended nc'; set(gateText, html); }
    else if (ended) fitBig(`${n ? fmt(n) : 'None'}`, true);   // re-review 432344c0 MUST-1 + final S1: a stop out, or no slot read yet, is no end (the dash above)
    const nets = M.networksOf(feed.meta, s).filter((n) => n.id !== 'external' && n.id !== 'other').length;   // networks only: the other-addresses and internet-facing buckets are not networks; pen item 5: said on the sub line, the card no longer says it
    set(hud.sub, dash ? '' : esc(isLive ? (s.progressKnown === false ? (s.step ? `${M.capFirst(s.step)}.` : 'The scan is running.') : `of the whole scan, estimated.${s.step ? ` ${M.capFirst(s.step)}.` : ''}`)
      : ended ? (noDevs ? (halting || unconfirmed || checking ? 'Devices: not checked yet.' : 'Devices: not checked in this scan.') : !n && (halting || unconfirmed || checking) ? 'No devices yet.' : `${M.pl(n, 'device', 'devices')} found${nets ? ` on ${fmt(nets)} network${nets > 1 ? 's' : ''}` : ''}.`) : 'Devices appear here the moment they answer.'));
    liveCount(isLive && !unconfirmed && !halting && !checking ? s.liveStep : null);
    // the card's headline and three numbers, counted from the devices drawn (each mark's meaning: key.js)
    const all = [...sc.recs().values()], nFrag = all.filter((r) => r.status === 'fragile').length, nWait = all.filter((r) => !r.lit && r.status === 'checking').length;
    const nUnchecked = all.filter((r) => !r.lit && r.status === 'not-checked').length;
    // Swayam 29 Nov on build 5 Live ("Polishing needed very much", pen item 5): the card was a paragraph of legend text with two
    // fragile counts ("9 fragile devices counted here were left alone" = the fragile ones carrying a level, vs "(17)" = every fragile
    // device). Now one plain headline and three numbers that add up (checked + left alone + still waiting = the devices drawn); every
    // mark's meaning is in "What each mark means" (key.js) only; ONE fragile count, from the lights (r.status 'fragile').
    // Each device counts at its own worst level (model.deviceMark: its findings and matches, as its light shows it), fragile ones
    // too (Live sweep 2 #30: a fragile camera's Medium finding counts): the headline reads them all; the fragile ones are said under
    // "left alone", so no device is counted twice among the three numbers.
    // NEXT 509 (D6): that last point was only this comment. Say it on the card: the "left alone" number is every fragile light;
    // the ones with a finding are also in the worst-problem headline above, so the two numbers are not one count.
    // The visible note's words live in FRAGILE_SPLIT below, so the card and this comment cannot drift.
    const by = { critical: 0, high: 0, medium: 0, low: 0 }; for (const r of all) if (by[r.level] != null) by[r.level] += 1;
    const yet = isLive || halting || unconfirmed || checking;   // review 873e80c2 MUST-1: a stop out or no slot read yet is no end
    const worst = Object.keys(by).find((l) => by[l]);
    const worstUnsure = worst ? all.filter((r) => r.level === worst && !r.sure).length : 0;   // Likely rows only (not confirmed), said as such (T07 review MUST-2; NEXT 298 words)
    // b9 S4/S5 (pen 29 Nov): a match with no score, or only possible matches (banner-only, disputed), is never "no known vulnerability"
    const nNoScore = all.filter((r) => r.level === 'unknown').length, nPossible = all.filter((r) => r.v?.possible?.length).length;   // review 2731ccad S2: any device with a possible row
    const loose = [nNoScore && `${fmt(nNoScore)} ${M.pl(nNoScore, 'device', 'devices')} with a match that has no score`, nPossible && `${fmt(nPossible)} ${M.pl(nPossible, 'device', 'devices')} with possible matches to check first`].filter(Boolean).join(', ');
    const what = nNoScore && nPossible ? 'confirmed or likely vulnerability with a score, or a finding' : `${nNoScore ? 'scored' : nPossible ? 'confirmed or likely' : 'known'} vulnerability or finding`;   // review 2731ccad S3; NIT 1: none fully checked: the counts follow a full stop
    const checked = all.filter((r) => r.lit && r.status !== 'fragile'), withProblem = checked.filter((r) => by[r.level] != null);
    const fragFinding = all.filter((r) => r.status === 'fragile' && by[r.level] != null).length;
    const split = Object.keys(by).map((l) => [l, withProblem.filter((r) => r.level === l).length]).filter(([, k]) => k).map(([l, k]) => `${fmt(k)} ${LEVEL_WORD[l]}`).join(' · ');
    // demo walk item 4 (A3): never a bare "Devices found." without a number: the count leads (0 included, said as "No devices")
    // review 98d74d46 MUST-2: devices never listed read "not checked", never none; a stop still out or not confirmed is not an end (the
    // feed reads so before the Stop answers): "No devices yet"
    const found = all.length ? `${fmt(all.length)} device${all.length === 1 ? '' : 's'} found` : noDevs ? 'Devices not checked'
      : s.phase.live || halting || unconfirmed || checking ? 'No devices yet' : 'No devices found';   // live: "No devices yet · looking.", stopping: "No devices yet."
    const head = !all.length || noDevs ? `${found}${s.phase.live && !halting && !noDevs ? ' · looking' : ''}.`
      : worst ? `Worst problem: ${LEVEL_WORD[worst]}, on ${fmt(by[worst])} ${M.pl(by[worst], 'device', 'devices')}${worstUnsure ? ` (${fmt(worstUnsure)} not confirmed)` : ''}${yet ? ' so far' : ''}.`
        : (yet ? 'No problem known yet.' : `${checked.length === all.length ? `No device has a ${what}`   // b9 honesty 10: never over devices not checked
          : checked.length ? `No ${what} on the ${fmt(checked.length)} ${M.pl(checked.length, 'device', 'devices')} checked` : `No ${what}; no device was fully checked`}${loose ? (checked.length ? `; ${loose}` : `. ${M.capFirst(loose)}`) : ''}.`);
    // B9 item 6: why they were left alone, from this run (model.fragileLine); no reasons in the feed: today's words
    const fragWhy = M.fragileLine(feed.meta.scope, all.filter((r) => r.status === 'fragile').map((r) => r.v));
    const num = (n, label, note) => `<div><b>${fmt(n)}</b><span>${label}</span>${note ? `<small>${note}</small>` : ''}</div>`;
    const nums = all.length && !noDevs ? `<div class="at-nums">${num(checked.length, yet ? 'checked so far' : 'checked', nWait ? `${fmt(nWait)} still being checked` : nUnchecked ? `${fmt(nUnchecked)} not checked${all.some((r) => r.nover) ? `: ${all.find((r) => r.nover).nover}` : ''}` : '')}${num(withProblem.length, 'with a problem', split)}${num(nFrag, 'left alone', `${fragWhy ?? 'fragile, not probed'}${fragFinding ? ` · ${fmt(fragFinding)} with a finding` : ''}`)}</div>` : '';
    // NEXT 509 (D6): the same split in words, on the card, so the "left alone" number is not read against the headline above as
    // two answers. Kept apart from the pinned number line above, which the existing UI pins hold.
    const fragSplit = nFrag && fragFinding ? `<p class="at-frag-split">${esc(FRAGILE_SPLIT(nFrag, fragFinding))}</p>` : '';
    hud.key.hidden = !all.length && !isLive;                  // nothing drawn after the run: the sub line and the scene say why
    set(hud.key, `<b class="at-head">${esc(head)}</b>${nums}${fragSplit}`);
    // an area the run did not check is never headed "none matched"
    // pen 30 Nov (ui-2's 0-row walk, item 1): with no device checked the stub gives the real reason (M.noneCheckedWhy); "every device
    // was left alone" only when every device is fragile; review 856f583d MUST-2: a Stop out, not confirmed or the slot not read
    // (yet) with no device checked never gets the ran-side words: it falls to the hold's "Not checked for known vulnerabilities."; a
    // held run that did check devices keeps its words as before this branch (review a7f80fd8 SHOULD-1), "so far" (NEXT 258)
    const showStub = ended && M.matchingDone(s) && !(t.matches > 0);
    hud.stub.hidden = !showStub;
    // SAFETY T07 (T07 review SHOULD-4): the run-again half is loopback only: the client view cannot start a scan
    // SAFETY T07b (T07 MUST-1): while the stop is not confirmed, no "ended" clause and no run-again half under the red alarm
    // NEXT 162 (bundle read): nor while a Stop is out or before the first slot read (the run's own state may be a failed stop's)
    if (showStub) set(hud.stub, M.matchingRan(s) && !(yet && !checked.length) ? (t.possible > 0 ? `<b>No confirmed or likely vulnerability matched${checked.length < all.length ? (checked.length ? ` on the ${fmt(checked.length)} ${M.pl(checked.length, 'device', 'devices')} checked` : all.every((r) => r.status === 'fragile') ? ': every device was left alone' : `: no device was fully checked (${esc(M.noneCheckedWhy(s))})`) : ''}${yet ? ' so far' : ''}; ${fmt(t.possible)} possible ${M.pl(t.possible, 'match', 'matches')} to check first.</b>`   // b9 S5
      : checked.length === all.length ? (yet ? '<b>No known vulnerabilities matched so far.</b>' : '<b>No known vulnerabilities matched in this run.</b>')   // b9 honesty 12: as the headline
      : checked.length ? `<b>No known vulnerabilities matched on the ${fmt(checked.length)} ${M.pl(checked.length, 'device', 'devices')} checked${yet ? ' so far' : ''}.</b>` : all.every((r) => r.status === 'fragile') ? '<b>No known vulnerabilities matched: every device was left alone, so there was little to match.</b>' : `<b>Not checked for known vulnerabilities: no device was fully checked (${esc(M.noneCheckedWhy(s))}).</b>`) : ctx.stopFailed?.() || ctx.stopping?.() || checkingSlot() ? '<b>Not checked for known vulnerabilities.</b>'
      : `<b>Not checked for known vulnerabilities.</b> ${esc(M.capFirst(M.uncheckedWhy(s)))}.${M.ON_LAN ? '' : ' Run a full scan to see them.'}`);
  }
  function stepStrip() {
    const s = feed.state, ended = !s.phase.live && s.run.state !== 'idle', unconfirmed = Boolean(ctx.stopFailed?.());   // T07b MUST-1
    const checking = !unconfirmed && checkingSlot();                                     // NEXT 162: a stopped step before the first read
    hud.steps.hidden = !s.stages.length;                     // no stage list (the client view): the step card's sentence says the step
    if (!s.stages.length) return;
    const dur = (a, b) => { const d = Math.max(0, Math.round(b - a)); return `${Math.floor(d / 60)}:${String(d % 60).padStart(2, '0')}`; };
    const html = s.stages.map((st) => {
      const full = st.plain || STEP_SHORT[st.name] || 'A step', short = STEP_SHORT[st.name] || full;
      // rehearsal Q6: one source with the card: a vulnerability step the feed calls done whose check left no result (coverage: not checked) says so
      // review 90e14a3e S1: the step's own area (app/feedview.py AREA_STAGE turned round; the other steps share their area's name)
      const area = { discover: 'devices', versions: 'services', wazuh: 'agent', analyse: 'findings' }[st.name] || st.name;
      const noResult = st.name === 'vulns' && ['done', 'partial'].includes(st.state) && Boolean(s.coverage?.vulns) && M.matchingDone(s) && !M.matchingRan(s)
        || (['done', 'partial'].includes(st.state) && ['missing', 'unreadable'].includes(s.coverage?.[area]?.state));   // review S1: a step whose area's file is missing or unreadable (feedview's coverage) reads "no result", never done
      // SAFETY NEXT 205 (29 Nov): an engine that died mid-run writes no end, so its stage stays 'running' in run.json while the run
      // reads ended (the manager's interrupted); such a stage was "working now" for good. Once the run has ended it words as a stopped
      // step does (the same holds), else the band's own word "interrupted" (review 66edb7cf NIT-2), and loses the running bar
      const deadRun = ended && st.state === 'running';
      // review 34ca2095 SHOULD 2: while the run is live an unreadable area may be a half-written file (feedview live_devices NOT_YET): "not read yet"
      const word = noResult ? (s.phase.live && s.coverage?.[area]?.state === 'unreadable' ? 'not read yet' : 'no result') : st.state === 'done' ? (st.started_t != null && st.finished_t != null ? `done in ${dur(st.started_t, st.finished_t)}` : 'done')
        : deadRun ? (unconfirmed ? STEP_UNCONF : checking ? 'checking…' : 'interrupted')
        : st.state === 'running' ? (s.step ? s.step.replace(/^this step (is )?/, '') : 'working now') : st.state === 'failed' ? 'could not finish' : st.state === 'skipped' ? (CONFIGURED_OFF.includes(st.reason) ? 'not part of this scan' : 'skipped')
          : st.state === 'stopped' ? (unconfirmed ? STEP_UNCONF : checking ? 'checking…' : 'stopped') : st.state === 'partial' ? 'partly done' : ended ? 'not started' : 'waiting';
      const k = noResult || deadRun ? 'wait' : ['done', 'running', 'failed', 'partial'].includes(st.state) ? st.state : 'wait';
      // final 3/3 SHOULD 5 (29 Nov): a stopped, failed, partly done or dead step's words are never cut (style.css .at-st.hold)
      const hold = deadRun || ['stopped', 'failed', 'partial'].includes(st.state) ? ' hold' : '';
      // sweep 2 #31 (28 Nov): a narrow column broke "Remote sign-in" after its hyphen ("sign- / in"); a hyphenated word stays whole
      return `<li class="at-st ${k}${hold}" title="${esc(`${full}: ${word}`)}"><b>${esc(short).replace(/\S+-\S+/g, (w) => `<span class="at-nw">${w}</span>`)}</b><i></i><span>${esc(word)}</span></li>`;
    }).join('');
    hud.stepList.style.setProperty('--n', String(s.stages.length));
    set(hud.stepList, html);
  }
  // ---------- the scene: Live picks open the device; the page's words follow each repaint (at most every 250 ms) ----------
  // UI polish item 3 (Swayam 28 Nov): the view turns, zooms and moves (opt.camera); the landscape is alive while a stage runs, the
  // same condition as the pill's live dot: never while a Stop is out, its stop is not confirmed, or the slot is not read yet
  const alive = () => feed.state.phase.live && !ctx.stopFailed?.() && !ctx.stopping?.() && !checkingSlot();
  // pen ruling 28 Nov: a plain wheel scrolls the page; the first one over the scene says how to zoom (once, for 2 s): pov.js, shared with the map
  const { viewChanged, wheelHint } = povBar;
  // NEXT 251 follow-up (pen 30 Nov): a held Stop's why for the scene's not-checked words (tooltip, card, the count below), in
  // said()/words()'s order from Live's own signals: its ctx has no lan, so words(ctx) would read "checking" for good on the LAN view;
  // frame's stopFailed / stopping already read the slot
  const heldWhy = () => (ctx.stopFailed?.() ? WHY_UNCONF : ctx.stopping?.() ? WHY_STOPPING : checkingSlot() ? CHECKING_WHY : '');
  const sc = createScene(root, feed, ctx, { districts: () => M.districtsOf(feed.meta, feed.state), plane: true, inetWord: (n) => inetWord(feed, ctx, n), pick: (id) => ctx.openDevice(id), enterWord: 'Press Enter to open.', heldWhy,
    camera: true, alive, viewChanged, wheelHint, twin: hud.twin, busy: () => new Set(alive() ? feed.state.liveStep?.now || [] : []), after: () => { emptyLine(); stepCard(); stepStrip(); }, keep: cards, clear });
  povBar.bind(sc);
  function cards() {                                         // the step card and "Happening now" (frame.js's rail) on the scene: rows keep beside them
    const c = root.querySelector('.at-scene').getBoundingClientRect();
    return [root.querySelector('.at-step'), root.closest('.page-live')?.querySelector('.rail')].filter(Boolean).map((e) => e.getBoundingClientRect())
      .filter((a) => a.width && a.top < c.bottom).map((a) => ({ l: a.left - c.left, r: a.right - c.left, b: a.bottom - c.top + 8 }));
  }
  // Live's home looks down a little (scene.js HOME_TILT): the plains also keep clear of the point-of-view buttons and their hint,
  // the 2D twin and the steps, wherever they sit (boxes on the scene, 8 px round each)
  function clear() {
    const c = root.querySelector('.at-scene').getBoundingClientRect();
    return [pov, root.querySelector('.at-twin'), root.querySelector('.at-steps')].filter((e) => e && !e.hidden).map((e) => e.getBoundingClientRect())
      .filter((a) => a.width && a.height).map((a) => ({ l: a.left - c.left - 8, r: a.right - c.left + 8, t: a.top - c.top - 8, b: a.bottom - c.top + 8 }));
  }
  const off = feed.on('tick', () => {
    const s = feed.state; keyRoom();                         // the card's words can move the button: the cap follows
    if (gateText && s.progressKnown !== false && s.phase.live) { const w = `${Math.round(Math.max(0, Math.min(1, s.progress)) * 100)}%`; if (gateText.textContent !== w) fitBig(w); }
  });
  sc.render();

  return {
    destroy() { off(); hudRO?.disconnect(); povBar.destroy(); cancelAnimationFrame(numRaf); markKey.el.removeEventListener('toggle', keyRoom); window.removeEventListener('resize', keyRoom); markKey.destroy(); sc.destroy(); root.remove(); },
    highlight(id) { sc.select(id); },
    stopChanged() { emptyLine(); stepCard(); stepStrip(); sc.redrawTwin(); sc.schedule(); },   // frame.js: the Stop's line changed (a failed stop needs no feed change to show); the plane repaints The internet's words
    screenPosition: (id) => sc.screenPosition(id),
  };
}
