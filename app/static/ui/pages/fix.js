import { buildPlan, heldWords } from './plan.js';
import { said, heldEnd, actionsOff, readSlot, whyNot } from './unconfirmed.js';
import { siteWhere } from './where.js';
// rework/js/pages/fix.js: Fix first. A ranked action plan from the findings and the CVE matches (feed only, no invented metric).
// Ranking: known-exploited first, then level, then confirmed before not confirmed, then the devices a fix reaches.
// Seam (T04, 27 Nov): planData() ranks and counts (through plan.js); view.head, view.why and view.item draw the head, the
// right-hand panel and one step; mount() wires the events and the 250 ms repaint. The page template stays in render(): it
// holds a LAN branch (the "Run the scan again" words), which moves only in a SAFETY commit (UI-EFFORT-1).
// T08 (27 Nov): design 3's Broadsheet frame (6-fix-first.png, paper): a kicker, the plan's own count as the headline with one
// highlighted phrase, the ranked list (one compact row per fix: its tags, CVEs and devices on one line, as the frame; no
// per-row buttons, the plan's one "Patch the top N" sits in the panel), and "Why these" beside it. No date, deadline, fix
// tracking or score estimate is shown: the console has none of them.
export function mount(host, feed, ctx) {
  const { model, ui } = ctx;
  const { esc, sevMark } = ui;

  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./fix.css', import.meta.url).href;
  document.head.appendChild(link);
  host.classList.add('pg-fix');
  host.innerHTML = '<div class="page"><div id="fx"></div></div>';
  const root = host.querySelector('#fx');

  let filter = 'all'; const expanded = new Set(); let dirty = true, last = '';

  const itemHTML = (it, i) => view.item(it, i, { model, ui, expanded });
  const where = () => siteWhere(ctx, feed);   // Q8: a range said once, as Home's kicker (pages/where.js)

  function render() {
    const d = planData(feed, model, filter);
    const { s, items, info, ranRan, fragile, fragileVuln, fragileBanner, fragilePort, fragileKev, shownItems, cnt } = d;
    const sw = said(ctx);   // SAFETY T08b (r2): while a Stop is out (not confirmed, or stopping), no stopped / ended words and no run-again
    const k = { model, ui, where: where(), sw, he: heldEnd(ctx) };   // r6 (NEXT 164): he, the end word held until the first slot read
    const notes = [];
    if (!ranRan && !s.phase.live) notes.push(`${model.capFirst(whyNot(ctx, model, s))}, so only findings are ranked here. Devices that were not checked are not shown as fine.`);
    if (fragile) notes.push(fragileNote({ fragile, vuln: fragileVuln, banner: fragileBanner, port: fragilePort, kev: fragileKev, lan: model.ON_LAN }));   // NEXT 262: what the plan lists
    const html = `<div class="fx-grid"><div class="fx-main">${view.head(d, k)}
      ${notes.length ? `<div class="fx-notes">${notes.map((n) => `<p>${esc(n)}</p>`).join('')}</div>` : ''}
      <section class="fx-plan" aria-label="The plan"><div class="panel-h"><h2>The plan</h2><div class="seg" role="group" aria-label="Show">
        <button data-f="all" aria-pressed="${filter === 'all'}">All ${items.length}</button><button data-f="kev" aria-pressed="${filter === 'kev'}"${d.kevOff ? ` title="${esc(model.KEV_MISSING_WORDS)}"` : ''}>Known exploited ${d.kevOff ? '—' : cnt('kev')}</button>
        <button data-f="finding" aria-pressed="${filter === 'finding'}">Findings ${cnt('finding')}</button><button data-f="vuln" aria-pressed="${filter === 'vuln'}">Vulnerabilities ${cnt('vuln')}</button></div></div>
        <div class="panel-b"><ol class="fx-list">${shownItems.map((it) => itemHTML(it, items.indexOf(it))).join('') || `<li class="fx-empty">${items.length ? 'Nothing in this view.' : (s.phase.live ? 'Nothing yet. Fixes appear here as the scan checks the devices.' : !ranRan ? `Nothing could be ranked: ${model.capFirst(whyNot(ctx, model, s))}. That is not the same as nothing found.${model.ON_LAN || actionsOff(ctx) ? '' : ' Run the scan again to get a plan.'}` : 'Nothing to fix was found. That is not a promise the network is safe: the scan cannot see inside devices.')}</li>`}</ol></div></section>
      ${info.length ? `<section class="fx-info"><div class="panel-h"><h2>Good to know</h2><span class="muted small">Not problems on their own</span></div><div class="panel-b"><ul>${info.map((it) => `<li>${sevMark('info', 'Info')}<div><b>${esc(it.title)}</b><p>${esc(it.text)} <span class="muted">${plural(it.devs.size, 'device', 'devices')}</span></p></div></li>`).join('')}</ul></div></section>` : ''}</div>
      ${view.why(d, k)}</div>`;
    if (html === last) return; last = html;
    root.innerHTML = html;
  }

  root.addEventListener('click', (e) => {
    const f = e.target.closest('[data-f]'); if (f) { filter = f.dataset.f; last = ''; render(); return; }
    const m = e.target.closest('[data-more]'); if (m) { const k = m.dataset.more; expanded.has(k) ? expanded.delete(k) : expanded.add(k); last = ''; render(); }
  });
  const offs = ['device', 'update', 'vuln', 'finding', 'done'].map((ev) => feed.on(ev, () => { dirty = true; }));
  offs.push(feed.on('reset', () => { dirty = true; }));
  const timer = setInterval(() => { if (dirty) { dirty = false; render(); } }, 250);
  render(); dirty = false;
  const unslot = readSlot(ctx, () => { last = ''; render(); });   // T08b r2 MUST-1: a stop out on a run this view does not show
  return { destroy() { unslot(); clearInterval(timer); offs.forEach((o) => o && o()); link.remove(); host.classList.remove('pg-fix'); }, stopChanged() { last = ''; render(); unslot.again(); } };   // T08b
}

// ----- data: the plan and its counts, no markup
export function planData(feed, model, filter) {
  const s = feed.state, items = buildPlan(feed, model), info = items.info;
  const all = new Set(); items.forEach((it) => it.devs.forEach((_, id) => all.add(id)));
  const ranRan = model.matchingRan(s), fragileIds = feed.devices().filter((v) => v.fragile).map((v) => v.id), fragile = fragileIds.length;
  const fragileInPlan = fragileIds.filter((id) => all.has(id)).length;   // item 4 #6: a finding from its port listing still reaches a fragile device
  // NEXT 262: which way each fragile device reached the plan. vuln: its CVE rows (headline: confirmed or likely, a version read
  // another way); banner: only a vuln-* rule on banner-only matches (review 44faa0ad MUST-1; possible rows count for nothing, so not
  // "its known vulnerabilities": review 1a45bdfa SHOULD-1); port: only other findings. vuln-* is the built-in rules' id prefix for
  // rules on vulnerability matches (vuln-kev-confirmed, vuln-kev-banner; config/rules.yml); a site rule named otherwise counts as port.
  const fragileSet = new Set(fragileIds), inAny = (id, f) => items.some((it) => f(it) && it.devs.has(id));
  const fragileVuln = fragileIds.filter((id) => inAny(id, (it) => it.kind === 'vuln')).length;
  const fragileBanner = fragileIds.filter((id) => !inAny(id, (it) => it.kind === 'vuln') && inAny(id, (it) => it.key.startsWith('f:vuln-'))).length;
  const fragilePort = fragileInPlan - fragileVuln - fragileBanner;
  const fragileKev = s.headline.some((r) => r.kev && fragileSet.has(r.device));
  const kevN = items.kevFixes, kevHeld = items.kevHeld, kevPos = items.filter((x) => x.kev && !x.confirmedKev).length;   // NEXT 325b: a fix that clears a known-exploited flaw; the rest held; NEXT 641a r4: kevPos = possible-KEV (not confirmed-tier)
  // NEXT 366: the "known-exploited CVEs, counted per device" figure counts one KEV CVE once per device, so the
  // not-checked gate reads that figure
  // (a banner-only KEV CVE can be a positive count even when its fix line was merged away); the k/h sentences are fix counts
  const kevOff = ranRan && model.kevNotChecked(feed.meta.knowledge_base, items.kevPairs);   // NEXT 354 M2 + 379: not checked, not 0; a positive count shows
  // cumulative reach of the first fixes
  const top = items.slice(0, 6), seen = new Set(), steps = top.map((it) => { let add = 0; it.devs.forEach((_, id) => { if (!seen.has(id)) { seen.add(id); add++; } }); return { it, add, cum: seen.size }; });
  const total = all.size || 1;
  const shownItems = items.filter((x) => filter === 'all' || (filter === 'kev' && x.kev) || (filter === 'finding' && x.kind === 'finding') || (filter === 'vuln' && x.kind === 'vuln'));
  const cnt = (f) => items.filter((x) => f === 'kev' ? x.kev : x.kind === f).length;
  return { s, items, info, all, ranRan, fragile, fragileInPlan, fragileVuln, fragileBanner, fragilePort, fragileKev, kevN, kevHeld, kevPos, kevOff, steps, total, shownItems, cnt };
}

const plural = (n, a, b) => `${n} ${n === 1 ? a : b}`;

/** NEXT 262 (pen 30 Nov): the Fix-first note on fragile devices says what the plan lists. Fragile devices get no probe; one can still
 *  reach the plan through CVE rows matched to a version read another way (frame.js FRAGILE_CVE_WHY: those sources stay out of the
 *  LAN view), through possible known-exploited matches from a version banner, or only through findings that needed no probe of it
 *  (open ports, maker, name, or the SIEM's agent list: review 1a45bdfa MUST-1). Counts in, fixed words out. */
export function fragileNote({ fragile, vuln = 0, banner = 0, port = 0, kev = false, lan = false }) {
  const head = plural(fragile, 'fragile device was', 'fragile devices were');
  const why = lan ? '' : ' (on another address merged into it, in an imported scan, or before it was marked fragile)';
  if (!vuln && !banner && !port) return `${head} not probed, on purpose, so no fixes are listed for ${fragile === 1 ? 'it' : 'them'}.`;
  const subj = (n) => (n === fragile ? (n === 1 ? 'It is' : n === 2 ? 'Both are' : `All ${n} are`) : `${n} ${n === 1 ? 'is' : 'are'}`);
  const out = [`${head} not probed, on purpose.`];
  if (vuln) out.push(`${subj(vuln)} in the plan through ${vuln === 1 ? 'its' : 'their'} known vulnerabilities${kev ? ', known-exploited ones included' : ''}, matched to a software version read another way${why}.`);
  if (banner) out.push(`${subj(banner)} in the plan through possible known-exploited matches, read from a version banner${vuln ? '' : why}.`);   // not 'only': a no-probe finding may name it too (review 390a1b0e MUST-1)
  if (port) out.push(`${subj(port)} in the plan only through findings that needed no probe of ${port === 1 ? 'it' : 'them'}.`);
  const rest = fragile - vuln - banner - port;
  if (rest) out.push(`No fixes are listed for the other ${rest}.`);
  return out.join(' ');
}
const WORDS = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten', 'Eleven', 'Twelve'];
const numWord = (n) => WORDS[n] || String(n);
// how a run ended, word for word as History says it (pages/history.js END; T01 N1): said only when it did not end done
const END = { partial: 'Partly finished', stopped: 'Stopped', interrupted: 'Interrupted', failed: 'Failed', imported: 'Imported', unreadable: 'Could not be read' };
const endWord = (st) => (!st || st === 'done' || st === 'idle' || st === 'running' || st === 'starting' ? '' : (END[st] || 'Could not be read'));

// ----- view: markup and words only (k = { model, ui, expanded } for an item; { model, ui, where } for the head and the panel)
export const view = {
  // the kicker (page · site, range), the plan's own count as the headline (one highlighted phrase), one sub line
  head(d, k) {
    const { esc } = k.ui, n = d.items.length;
    const end = k.he ?? endWord(d.s.run && d.s.run.state);   // T08b: a Stop is out, never "Stopped"; r6: Checking… before the first slot read
    const first = n ? `${numWord(n)} ${n === 1 ? 'fix' : 'fixes'} ${end ? 'from what the scan found' : 'in the plan'}.` :   // 3B: a run that ended short says where the fixes came from
      !d.ranRan && !d.s.phase.live ? 'No fixes could be ranked.' : 'No fixes in the plan.';   // review d4d5693c SHOULD-2
    const kev = d.ranRan && d.kevOff ? ` ${k.model.KEV_MISSING_WORDS}.` : d.ranRan && d.kevN ? ` ${numWord(d.kevN)} ${d.kevN === 1 ? 'is for a flaw' : 'are for flaws'} attackers already use: start at the top.` : '';
    const held = d.ranRan ? heldWords(n, d.kevN, d.kevHeld, numWord) : '';   // NEXT 325b r1 SHOULD-2
    const possible = d.ranRan && d.kevPos ? ` ${d.kevPos === 1 ? 'One may be' : d.kevPos === 2 ? 'Both may be' : `${numWord(d.kevPos)} may be`} for ${d.kevPos === 1 ? 'a flaw' : 'flaws'} attackers already use (version banner only, not confirmed).` : '';   // NEXT 641a r4: plural
    return `<p class="fx-kicker">Fix first · ${esc(k.where)}${end ? ` · <b class="fx-end">${esc(end)}</b>` : ''}</p>
      <h1 class="fx-h">${n ? `<span class="hl">${esc(first)}</span>` : esc(first)}</h1>
      <p class="fx-sub">One ranked plan: known-exploited first, then by level, confirmed before not confirmed, with what to do and how many devices each fix reaches.${esc(kev)}${esc(held)}${esc(possible)}</p>`;
  },
  // "Why these": the plan's three figures, how far the first fixes reach, and the two ways on
  why(d, k) {
    const { model, ui } = k, { esc, svgIcon } = ui, { levelClass } = model;
    const { s, items, all, ranRan, kevN, kevOff, steps, total } = d;
    if (!items.length) return '<aside class="fx-why" aria-label="Why these fixes"><h2>The plan</h2><p class="steel">Fixes appear here once the scan finds something to fix.</p></aside>';
    const chart = `<ol class="fx-steps" aria-label="How many devices the first fixes reach">${steps.map((st, i) => `<li><span class="n">${i + 1}</span><span class="lab" title="${esc(st.it.title)}">${esc(st.it.title)}</span>
      <span class="track"><i class="prev" style="width:${((st.cum - st.add) / total) * 100}%"></i><i class="add lv-${levelClass(st.it.level)} ${st.it.sure ? '' : 'unsure'}" style="width:${(st.add / total) * 100}%"></i></span>
      <span class="num">${st.cum}<small> of ${all.size}</small></span></li>`).join('')}</ol>`;
    return `<aside class="fx-why" aria-label="Why these fixes"><h2>Why ${items.length === 1 ? 'this one' : `these ${numWord(items.length).toLowerCase()}`}</h2>
      <div class="fx-sum"><div class="fx-big"><b>${items.length}</b><span>${items.length === 1 ? 'fix' : 'fixes'} in the plan</span></div>
        <div class="fx-big${ranRan && !kevOff ? ' kev' : ''}"><b>${ranRan && !kevOff ? kevN : '—'}</b><span>fixes for known-exploited CVEs<small>${kevOff ? model.KEV_MISSING_LOWER : ranRan ? 'on the CISA list' : 'not checked in this scan'}</small></span></div>
        <div class="fx-big"><b>${all.size}</b><span>of ${ui.fmt(model.totals(s).devices)} ${model.pl(model.totals(s).devices, 'device', 'devices')}<small>have a finding or a match</small></span></div></div>
      <div class="fx-chart"><h3>The first ${steps.length} ${steps.length === 1 ? 'fix reaches' : 'fixes reach'} ${steps[steps.length - 1].cum} of ${all.size} ${model.pl(all.size, 'device', 'devices')} that need attention</h3>${chart}</div>
      <div class="fx-why-f"><button class="btn soon" data-soon="Sends the whole plan to Patching as one change for approval.">${svgIcon('patch')}Patch the top ${Math.min(5, items.length)}</button><a class="btn" href="#/reports">Reports</a></div></aside>`;
  },
  item(it, i, { model, ui, expanded }) {
    const { esc, sevMark, kevTag } = ui, { levelClass } = model;
    const devs = [...it.devs], open = expanded.has(it.key), shown = open ? devs : devs.slice(0, 6), unsure = !it.sure;
    const cves = [...it.cves];
    return `<li class="fx-item ${unsure ? 'unsure' : ''} lv-${levelClass(it.level)}" data-key="${esc(it.key)}">
      <div class="fx-rank" aria-label="Step ${i + 1}">${i + 1}</div>
      <div class="fx-body">
        <h3>${esc(it.title)}</h3>
        <p><b class="steel">What to do:</b> ${esc(it.text)}</p>
        <div class="row fx-tags">${sevMark(it.level, it.zero ? model.ZERO_WORD : undefined)}${it.kev ? kevTag(it.kevWord) : ''}${unsure ? '<span class="conf">not confirmed</span>' : ''}${it.kind === 'finding' ? '<span class="fx-kind">Finding</span>' : '<span class="fx-kind">Known vulnerabilities</span>'}
          ${cves.length ? `<span class="chips fx-cves">${cves.slice(0, 4).map((c) => `<button class="chip btnchip mono" data-cve="${esc(c)}">${esc(c)}</button>`).join('')}${cves.length > 4 ? `<span class="chip">+${cves.length - 4} more</span>` : ''}</span>` : ''}
          <span class="chips fx-devs">${shown.map(([id, nm]) => `<button class="chip btnchip mono" data-dev="${esc(id)}">${esc(nm)}</button>`).join('')}${devs.length > 6 ? `<button class="chip btnchip fx-more" data-more="${esc(it.key)}" aria-expanded="${open}">${open ? 'Show fewer' : `+${devs.length - 6} more`}</button>` : ''}</span></div>
      </div>
      <div class="fx-reach" title="Devices this fix applies to"><b>${it.devs.size}</b><span>${it.devs.size === 1 ? 'device' : 'devices'}</span>${it.cves.size ? `<small>${plural(it.cves.size, 'CVE', 'CVEs')}</small>` : ''}</div>
    </li>`;
  },
};
