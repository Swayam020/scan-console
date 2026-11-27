import { buildPlan } from './plan.js';
// rework/js/pages/fix.js: Fix first. A ranked action plan from the findings and the CVE matches (feed only, no invented metric).
// Ranking: known-exploited first, then level, then confirmed before not confirmed, then the devices a fix reaches.
// Seam (T04, 27 Nov): planData() ranks and counts (through plan.js) and view.item draws one step; mount() wires the events
// and the 250 ms repaint. The page template stays in render(): it holds a LAN branch (the "Run the scan again" words),
// which moves only in a SAFETY commit (UI-EFFORT-1). A reskin swaps view and that template (and fix.css), never planData.
export function mount(host, feed, ctx) {
  const { model, ui } = ctx;
  const { esc, sevMark, kevTag, svgIcon, nameOf, totalsBlock } = ui;
  const { levelOf, honesty, LEVEL_RANK, LEVEL_LABEL, fixFor, clientText, matchingRan, levelClass } = model;

  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./fix.css', import.meta.url).href;
  document.head.appendChild(link);
  host.classList.add('pg-fix');
  host.innerHTML = '<div class="page"><div id="fx"></div></div>';
  const root = host.querySelector('#fx');

  let filter = 'all'; const expanded = new Set(); let dirty = true, last = '';

  const itemHTML = (it, i) => view.item(it, i, { model, ui, expanded });

  function render() {
    const { s, items, info, all, ranRan, fragile, kevN, steps, total, shownItems, cnt } = planData(feed, model, filter);
    const chart = steps.length ? `<ol class="fx-steps" aria-label="How many devices the first fixes reach">${steps.map((st, i) => `<li><span class="n">${i + 1}</span><span class="lab" title="${esc(st.it.title)}">${esc(st.it.title)}</span>
      <span class="track"><i class="prev" style="width:${((st.cum - st.add) / total) * 100}%"></i><i class="add lv-${levelClass(st.it.level)} ${st.it.sure ? '' : 'unsure'}" style="width:${(st.add / total) * 100}%"></i></span>
      <span class="num">${st.cum}<small> of ${all.size}</small></span></li>`).join('')}</ol>` : '';
    const notes = [];
    if (!ranRan && !s.phase.live) notes.push(`${model.capFirst(model.uncheckedWhy(s))}, so only findings are ranked here. Devices that were not checked are not shown as fine.`);
    if (fragile) notes.push(`${plural(fragile, 'fragile device was', 'fragile devices were')} not probed, on purpose, so no fixes are listed for ${fragile === 1 ? 'it' : 'them'}.`);
    const html = `${totalsBlock()}
      <div class="page-head"><div><h1>Fix first</h1><p>One ranked plan: confirmed problems first, known-exploited ones at the top, with what to do and how many devices each fix reaches.</p></div>
        ${items.length ? `<button class="btn small soon" data-soon="Sends the whole plan to Patching as one change for approval." >${svgIcon('patch')}Patch the top ${Math.min(5, items.length)}</button>` : ''}</div>
      ${items.length ? `<section class="panel fx-hero" aria-label="Plan summary">
        <div class="fx-sum"><div class="fx-big"><b>${items.length}</b><span>${items.length === 1 ? 'fix' : 'fixes'} in the plan</span></div>
          <div class="fx-big${ranRan ? ' kev' : ''}"><b>${ranRan ? kevN : '—'}</b><span>fixes for known-exploited CVEs<small>${ranRan ? 'on the CISA list' : 'not checked in this scan'}</small></span></div>
          <div class="fx-big"><b>${all.size}</b><span>of ${ui.fmt(model.totals(s).devices)} ${model.pl(model.totals(s).devices, 'device', 'devices')}<small>have a finding or a match</small></span></div></div>
        <div class="fx-chart"><h2>The first ${steps.length} ${steps.length === 1 ? 'fix reaches' : 'fixes reach'} ${steps[steps.length - 1].cum} of ${all.size} ${model.pl(all.size, 'device', 'devices')} that need attention</h2>${chart}</div></section>` : ''}
      ${notes.length ? `<div class="fx-notes">${notes.map((n) => `<p>${esc(n)}</p>`).join('')}</div>` : ''}
      <section class="panel fx-plan"><div class="panel-h"><h2>The plan</h2><div class="seg" role="group" aria-label="Show">
        <button data-f="all" aria-pressed="${filter === 'all'}">All ${items.length}</button><button data-f="kev" aria-pressed="${filter === 'kev'}">Known exploited ${cnt('kev')}</button>
        <button data-f="finding" aria-pressed="${filter === 'finding'}">Findings ${cnt('finding')}</button><button data-f="vuln" aria-pressed="${filter === 'vuln'}">Vulnerabilities ${cnt('vuln')}</button></div></div>
        <div class="panel-b"><ol class="fx-list">${shownItems.map((it) => itemHTML(it, items.indexOf(it))).join('') || `<li class="fx-empty">${items.length ? 'Nothing in this view.' : (s.phase.live ? 'Nothing yet. Fixes appear here as the scan checks the devices.' : !ranRan ? `Nothing could be ranked: ${model.capFirst(model.uncheckedWhy(s))}. That is not the same as nothing found.${model.ON_LAN ? '' : ' Run the scan again to get a plan.'}` : 'Nothing to fix was found. That is not a promise the network is safe: the scan cannot see inside devices.')}</li>`}</ol></div></section>
      ${info.length ? `<section class="panel fx-info"><div class="panel-h"><h2>Good to know</h2><span class="muted small">Not problems on their own</span></div><div class="panel-b"><ul>${info.map((it) => `<li>${sevMark('info', 'Info')}<div><b>${esc(it.title)}</b><p>${esc(it.text)} <span class="muted">${plural(it.devs.size, 'device', 'devices')}</span></p></div></li>`).join('')}</ul></div></section>` : ''}`;
    // the frame refreshes #totals on its own: keep that node, compare the rest
    const sig = html.replace(/<div class="totals"[\s\S]*?<\/div>\s*(?=<div class="page-head">)/, '');
    if (sig === last) return; last = sig;
    const tot = root.querySelector('#totals');
    root.innerHTML = html;
    if (tot) root.querySelector('#totals').replaceWith(tot);
  }

  root.addEventListener('click', (e) => {
    const f = e.target.closest('[data-f]'); if (f) { filter = f.dataset.f; last = ''; render(); return; }
    const m = e.target.closest('[data-more]'); if (m) { const k = m.dataset.more; expanded.has(k) ? expanded.delete(k) : expanded.add(k); last = ''; render(); }
  });
  const offs = ['device', 'update', 'vuln', 'finding', 'done'].map((ev) => feed.on(ev, () => { dirty = true; }));
  offs.push(feed.on('reset', () => { dirty = true; }));
  const timer = setInterval(() => { if (dirty) { dirty = false; render(); } }, 250);
  render(); dirty = false;
  return { destroy() { clearInterval(timer); offs.forEach((o) => o && o()); link.remove(); host.classList.remove('pg-fix'); } };
}

// ----- data: the plan and its counts, no markup
export function planData(feed, model, filter) {
  const s = feed.state, items = buildPlan(feed, model), info = items.info;
  const all = new Set(); items.forEach((it) => it.devs.forEach((_, id) => all.add(id)));
  const ranRan = model.matchingRan(s), fragile = feed.devices().filter((v) => v.fragile).length;
  const kevN = items.filter((x) => x.kev).length;
  // cumulative reach of the first fixes
  const top = items.slice(0, 6), seen = new Set(), steps = top.map((it) => { let add = 0; it.devs.forEach((_, id) => { if (!seen.has(id)) { seen.add(id); add++; } }); return { it, add, cum: seen.size }; });
  const total = all.size || 1;
  const shownItems = items.filter((x) => filter === 'all' || (filter === 'kev' && x.kev) || (filter === 'finding' && x.kind === 'finding') || (filter === 'vuln' && x.kind === 'vuln'));
  const cnt = (f) => items.filter((x) => f === 'kev' ? x.kev : x.kind === f).length;
  return { s, items, info, all, ranRan, fragile, kevN, steps, total, shownItems, cnt };
}

const plural = (n, a, b) => `${n} ${n === 1 ? a : b}`;

// ----- view: markup and words only (k = { model, ui, expanded })
export const view = {
  item(it, i, { model, ui, expanded }) {
    const { esc, sevMark, kevTag, svgIcon } = ui, { levelClass } = model;
    const devs = [...it.devs], open = expanded.has(it.key), shown = open ? devs : devs.slice(0, 6), unsure = !it.sure;
    const cves = [...it.cves];
    return `<li class="fx-item ${unsure ? 'unsure' : ''} lv-${levelClass(it.level)}" data-key="${esc(it.key)}">
      <div class="fx-rank" aria-label="Step ${i + 1}">${i + 1}</div>
      <div class="fx-body">
        <div class="row">${sevMark(it.level)}${it.kev ? kevTag() : ''}${unsure ? '<span class="conf">not confirmed</span>' : ''}${it.kind === 'finding' ? '<span class="fx-kind">Finding</span>' : '<span class="fx-kind">Known vulnerabilities</span>'}</div>
        <h3>${esc(it.title)}</h3>
        <p><b class="steel">What to do:</b> ${esc(it.text)}</p>
        ${cves.length ? `<div class="chips fx-cves">${cves.slice(0, 4).map((c) => `<button class="chip btnchip mono" data-cve="${esc(c)}">${esc(c)}</button>`).join('')}${cves.length > 4 ? `<span class="chip">+${cves.length - 4} more</span>` : ''}</div>` : ''}
        <div class="chips">${shown.map(([id, nm]) => `<button class="chip btnchip" data-dev="${esc(id)}">${esc(nm)}</button>`).join('')}${devs.length > 6 ? `<button class="chip btnchip fx-more" data-more="${esc(it.key)}" aria-expanded="${open}">${open ? 'Show fewer' : `+${devs.length - 6} more`}</button>` : ''}</div>
        <div class="row fx-act"><button class="btn small soon" data-soon="Sends this fix to Patching for approval.">${svgIcon('patch')}Patch this</button><button class="btn small ghost" data-soon="Accepting a risk records who decided and why.">Accept the risk</button></div>
      </div>
      <div class="fx-reach" title="Devices this fix applies to"><b>${it.devs.size}</b><span>${it.devs.size === 1 ? 'device' : 'devices'}</span>${it.cves.size ? `<small>${plural(it.cves.size, 'CVE', 'CVEs')}</small>` : ''}</div>
    </li>`;
  },
};
