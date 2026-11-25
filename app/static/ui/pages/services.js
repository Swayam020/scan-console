// Services page (build-out, 24 Nov). Catalogue from feed.meta.services (+ Patching, Monitoring under "Act on findings", BRIEF §4).
// Planned services show no numbers (BRIEF §3.2). Live counts come only from feed.state / feed.devices().
export function mount(host, feed, ctx) {
  const { esc, svgIcon, head, fmt } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./services.css', import.meta.url).href; document.head.appendChild(link);
  const LAB = { live: 'Live', preview: 'Preview', planned: 'Coming soon' };
  let filter = 'all';
  const catalogue = () => [...feed.meta.services,
    { group: 'Act on findings', name: 'Patching', status: 'planned', says: 'Applies fixes with your approval. Needs our device agent.', go: 'patching' },
    { group: 'Act on findings', name: 'Continuous monitoring', status: 'planned', says: 'Repeating scans and an alert when something changes.', go: 'monitoring' }];
  // a number only for a live service whose figure the feed really has
  function fact(s) {
    const st = feed.state, t = ctx.model.totals(st);
    if (s.status === 'planned') return '';
    if (s.name === 'LAN scanner') { const n = feed.devices().filter((v) => v.service !== 'external').length; return `<b>${fmt(n)}</b> ${ctx.model.pl(n, 'device', 'devices')} found on your networks`; }
    if (s.name === 'Device vulnerabilities') return t.matches == null ? 'Not checked in this scan' : t.matches ? `<b>${fmt(t.matches)}</b> ${ctx.model.pl(t.matches, 'match', 'matches')}, ${fmt(t.notConfirmed)} not confirmed` : 'No matches found';
    if (s.name === 'Agent coverage' && feed.meta.siem === 'none') return 'Needs the optional SIEM add-on';
    if (s.name === 'Reports and run comparison') return 'This scan is listed under Reports';
    if (s.name === 'External scanner') { const n = feed.devices().filter((v) => v.service === 'external').length; return n ? `<b>${fmt(n)}</b> internet-facing found` : ''; }
    return '';
  }
  const addOnOnly = (s) => s.name === 'Agent coverage' && feed.meta.siem === 'none';   // runs on the optional SIEM add-on (review 2)
  function card(s) {
    const planned = s.status === 'planned', f = fact(s);
    return `<div class="svc ${s.status}" data-status="${s.status}"><span class="ic">${svgIcon(planned ? 'clock' : 'check')}</span><div>
      <h3>${esc(s.name)} ${addOnOnly(s) ? '<span class="pill planned">Add-on</span>' : `<span class="pill ${s.status}">${LAB[s.status] || s.status}</span>`}</h3><p>${esc(s.says)}</p>
      ${f ? `<div class="svc-fact">${f}</div>` : ''}${planned || (s.name === 'Agent coverage' && feed.meta.siem === 'none') ? `<div class="svc-nc">Not connected</div>` : ''}
      ${planned ? (s.go ? `<a class="btn small" href="#/${s.go}">Open the ${esc(s.name === 'Patching' ? 'Patching' : 'Monitoring')} page</a>` : `<button class="btn small soon" data-soon="${esc(s.name)} is on the roadmap. We will tell you when it is ready.">Notify me</button>`) : ''}</div></div>`;
  }
  function render() {
    const cat = catalogue(), groups = [...new Set(cat.map((s) => s.group))];
    const n = (st) => cat.filter((s) => s.status === st).length;
    const strip = `<div class="sv-strip">
      <div class="sv-tot"><b>${n('live')}</b><span>services live</span></div>
      <div class="sv-tot"><b>${n('preview')}</b><span>in preview</span></div>
      <div class="sv-tot planned"><b>${n('planned')}</b><span>coming soon, not connected</span></div>
      <div class="sv-map" aria-label="Services by group: live, preview, coming soon">${groups.map((g) => { const L = cat.filter((s) => s.group === g);
        return `<a class="sv-g" href="#/services" data-jump="${esc(g)}"><span class="sv-gn">${esc(g)}</span><span class="sv-dots">${L.map((s) => `<i class="d ${s.status}" title="${esc(s.name)}: ${LAB[s.status]}"></i>`).join('')}</span><span class="sv-gc">${L.filter((s) => s.status !== 'planned').length} of ${L.length} available</span></a>`; }).join('')}</div></div>`;
    const seg = `<div class="sv-filter" role="group" aria-label="Show">${[['all', 'All'], ['live', 'Live'], ['preview', 'Preview'], ['planned', 'Coming soon']].map(([k, l]) => `<button class="btn small ${filter === k ? 'on' : ''}" data-f="${k}" aria-pressed="${filter === k}">${l}</button>`).join('')}</div>`;
    host.innerHTML = `<div class="page pg-services" data-testid="services">${head('Services', 'Everything the product does, and what is coming. Coming-soon services say what they need first.', seg)}
      ${strip}
      ${groups.map((g) => { const L = cat.filter((s) => s.group === g && (filter === 'all' || s.status === filter)); if (!L.length) return '';
        return `<section class="svc-group" id="sv-${esc(g.replace(/\W+/g, '-'))}"><h2>${esc(g)} <span class="muted">${L.length}</span></h2><div class="grid3">${L.map(card).join('')}</div></section>`; }).join('')
        || '<p class="steel">No services in this view.</p>'}
      <p class="sv-foot muted">Cloud and device-agent services are shown so you can see the whole product. They are not connected, so they show no numbers.</p></div>`;
  }
  const onClick = (e) => {
    const b = e.target.closest('[data-f]'); if (b) { filter = b.dataset.f; render(); return; }
    const j = e.target.closest('[data-jump]'); if (j) { e.preventDefault(); host.querySelector('#sv-' + j.dataset.jump.replace(/\W+/g, '-'))?.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  };
  host.addEventListener('click', onClick);
  let last = '', timer = 0;
  const sig = () => { const t = ctx.model.totals(feed.state); return [t.devices, t.ports, t.matches, t.notConfirmed].join('|'); };
  const tick = () => { if (timer) return; timer = setTimeout(() => { timer = 0; const s = sig(); if (s !== last) { last = s; render(); } }, 250); };
  const offs = ['reset', 'device', 'vuln', 'update'].map((ev) => feed.on(ev, ev === 'reset' ? () => { last = sig(); render(); } : tick));
  last = sig(); render();
  return { destroy() { offs.forEach((o) => o()); clearTimeout(timer); host.removeEventListener('click', onClick); link.remove(); } };
}
