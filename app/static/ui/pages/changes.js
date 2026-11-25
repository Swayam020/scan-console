// pages/changes.js: Changes. What changed since the previous scan, as a before/after bar, tiles, then the lists.
// Data: feed.state.diff ({ previous, new[], gone[], changes[{id, opened[], closed[]}] }) and the live devices. Never invents a past scan.
export function mount(host, feed, ctx) {
  const { model, ui } = ctx;
  const { esc, sevMark, svgIcon, nameOf, roleLabel, classOf } = ui;
  const { deviceMark, deviceStatus, portText } = model;

  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./changes.css', import.meta.url).href;
  document.head.appendChild(link);
  host.classList.add('pg-changes');
  host.innerHTML = '<div class="page"><div id="ch"></div></div>';
  const root = host.querySelector('#ch');
  let dirty = true, last = '';
  const plural = (n, a, b) => `${n} ${n === 1 ? a : b}`;
  const stamp = (id) => { const m = /^(\d{4})(\d\d)(\d\d)_(\d\d)(\d\d)/.exec(id || ''); if (!m) return ''; return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5])).toLocaleString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }); };

  const headBtns = `<div class="row"><button class="btn small" data-soon="Comparing two scans comes with a later release.">Compare two scans</button><button class="btn small ghost" data-soon="Emails you when a new device or a new open port appears. Needs repeating scans (Monitoring).">${svgIcon('monitor')}Alert me on changes</button></div>`;
  const soonPanel = `<section class="panel ch-soon"><div class="panel-h"><h2>New and fixed vulnerabilities <span class="pill planned">Soon</span></h2></div><div class="panel-b">
      <p>Which known vulnerabilities appeared and which were fixed since the last scan. It needs the previous scan's vulnerability list, which this comparison does not carry yet.</p>
      <button class="btn small soon" data-soon="Lists known vulnerabilities that are new, fixed or still open between two scans.">Show new and fixed</button></div></section>`;

  function render() {
    const s = feed.state, d = s.diff, live = s.phase.live;
    const lan = feed.devices().filter((v) => v.service !== 'external');
    const nDev = model.totals(s).devices;             // the device count is the snapshot's (totals.devices_found), never counted here
    let html;
    if (!d && live) {
      html = `${head()}<section class="panel ch-empty"><div class="ch-ghost" aria-hidden="true"><i></i><i></i></div><div><h2>The comparison appears when this scan finishes</h2><p>It will show new devices, devices that are gone, and ports that opened or closed since the previous scan.</p></div></section>${soonPanel}`;
    } else if (!d) {
      html = `${head()}<section class="panel ch-empty"><div class="ch-ghost" aria-hidden="true"><i class="none">No comparison</i><i class="now" style="width:${lan.length ? 70 : 30}%">This scan: ${ui.fmt(nDev)}</i></div><div><h2>The comparison was not made</h2><p>${['stopped', 'interrupted'].includes(s.run.state) ? 'This scan stopped before it could be compared with an earlier one.' : 'No comparison with an earlier scan is available for this scan.'} Nothing is listed as new or gone.</p></div></section>${soonPanel}`;
    } else if (d.previous == null) {
      html = `${head()}<section class="panel ch-empty"><div class="ch-ghost" aria-hidden="true"><i class="none">No earlier scan</i><i class="now" style="width:${lan.length ? 70 : 30}%">This scan: ${ui.fmt(nDev)}</i></div><div><h2>This is the first scan of this network</h2>
        <p>There is no earlier scan to compare with, so nothing is listed as new or gone. ${esc(nDev ? `This scan found ${ui.fmt(nDev)} ${nDev === 1 ? 'device' : 'devices'}; the next scan will be compared with it.` : '')}</p>
        <div class="row"><button class="btn small soon" data-soon="Repeats the scan on a schedule so every change is caught (Monitoring).">${svgIcon('clock')}Schedule the next scan</button></div></div></section>${soonPanel}`;
    } else {
      const nw = d.new || [], gone = d.gone || [], chg = d.changes || [];
      const opened = chg.reduce((n, c) => n + (c.opened || []).length, 0), closed = chg.reduce((n, c) => n + (c.closed || []).length, 0);
      const now = lan.length, before = Math.max(0, now - nw.length + gone.length), kept = Math.max(0, now - nw.length), max = Math.max(now, before, 1);
      const w = (n) => `${(n / max) * 100}%`;
      const prev = stamp(d.previous);
      const total = nw.length + gone.length + chg.length;
      const newRows = nw.map((id) => { const v = feed.device(id), st = v ? deviceStatus(v, s) : '', mk = v ? deviceMark(v) : null;
        const vul = !v ? '' : st === 'fragile' ? '<span class="muted">Not probed, on purpose</span>' : st === 'checking' ? '<span class="muted"><span class="live-dot"></span>Being checked</span>' : st === 'not-checked' ? '<span class="muted">Not checked</span>'
          : mk.level === 'none' ? '<span class="muted">No known vulnerabilities found</span>' : `${sevMark(mk.level)}${mk.sure ? '' : ' <span class="conf">not confirmed</span>'} ${v.vulns.length ? `<span class="muted">· ${plural(v.vulns.length, 'known vulnerability', 'known vulnerabilities')}</span>` : ''}`;
        return `<li><span class="devico">${svgIcon(v ? classOf(v) : 'unknown')}</span><div class="who"><button class="linkish" data-dev="${esc(id)}">${esc(v ? nameOf(v) : id)}</button><span class="steel small">${esc(v ? roleLabel(v) : '')} · <span class="mono">${esc(id)}</span></span></div><div class="what">${vul}</div></li>`; }).join('');
      const chgRows = chg.map((c) => { const v = feed.device(c.id);
        return `<li><span class="devico">${svgIcon(v ? classOf(v) : 'unknown')}</span><div class="who"><button class="linkish" data-dev="${esc(c.id)}">${esc(v ? nameOf(v) : c.id)}</button><span class="steel small">${esc(v ? roleLabel(v) : '')} · <span class="mono">${esc(c.id)}</span></span></div>
        <div class="what ports">${(c.opened || []).map((p) => `<span class="pt open"><b>Opened</b> <span class="mono">${portText(p.port)}</span>${p.product ? ` ${esc(p.product)}` : ''}</span>`).join('')}${(c.closed || []).map((p) => `<span class="pt shut"><b>Closed</b> <span class="mono">${portText(p.port)}</span>${p.product ? ` ${esc(p.product)}` : ''}</span>`).join('')}</div></li>`; }).join('');
      const goneRows = gone.map((id) => `<li><span class="devico">${svgIcon('unknown')}</span><div class="who"><span class="mono">${esc(id)}</span><span class="steel small">Answered last time, not this time</span></div><div class="what"><span class="muted">It may be switched off or removed.</span></div></li>`).join('');
      const group = (title, cls2, n, rows) => n ? `<section class="panel ch-list ${cls2}"><div class="panel-h"><h2>${title}</h2><span class="ch-n">${n}</span></div><div class="panel-b"><ul>${rows}</ul></div></section>` : '';
      html = `${head()}
      <section class="panel ch-hero" aria-label="Before and after">
        <div class="ch-compare"><h2>${total ? `${plural(total, 'change', 'changes')} since the previous scan` : 'Nothing changed since the previous scan'}</h2>
          <div class="ch-bars" role="img" aria-label="${before} devices before, ${now} devices now: ${nw.length} new, ${gone.length} gone">
            <div class="ch-bar"><span class="lab">Previous scan · your networks<small>${esc(prev)}</small></span><span class="trk"><i class="kept" style="width:${w(kept)}"></i><i class="gone" style="width:${w(gone.length)}"></i></span><span class="val">${before}<small> devices</small></span></div>
            <div class="ch-bar"><span class="lab">This scan · your networks<small>${esc(ui.fmtTime(feed.meta.run.started))}</small></span><span class="trk"><i class="kept" style="width:${w(kept)}"></i><i class="new" style="width:${w(nw.length)}"></i></span><span class="val">${now}<small> devices</small></span></div></div>
          <div class="ch-key"><span><i class="kept"></i>On both scans</span><span><i class="new"></i>New</span><span><i class="gone"></i>No longer found</span></div>
          <p class="muted small">Counts cover your own networks only, not the internet-facing scan. The devices in the previous scan are worked out from this comparison.</p></div>
        <div class="ch-tiles"><div class="t new"><b>${nw.length}</b><span>new ${nw.length === 1 ? 'device' : 'devices'}</span></div><div class="t gone"><b>${gone.length}</b><span>no longer found</span></div>
          <div class="t open"><b>${opened}</b><span>ports opened<small>${plural(chg.filter((c) => (c.opened || []).length).length, 'device', 'devices')}</small></span></div><div class="t shut"><b>${closed}</b><span>ports closed<small>${plural(chg.filter((c) => (c.closed || []).length).length, 'device', 'devices')}</small></span></div></div>
      </section>
      <div class="ch-cols">${group('New devices', 'new', nw.length, newRows)}${group('Ports changed', 'ports', chg.length, chgRows)}${group('No longer found', 'gone', gone.length, goneRows)}</div>
      ${total ? '' : '<section class="panel ch-empty"><div><h2>The network looks the same</h2><p>Same devices and same open ports as last time. That says nothing about problems inside the devices.</p></div></section>'}
      ${soonPanel}`;
    }
    if (html === last) return; last = html; root.innerHTML = html;
  }
  function head() { return `<div class="page-head"><div><h1>Changes</h1><p>What changed since the previous scan: new devices, devices that are gone, and ports that opened or closed.</p></div>${headBtns}</div>`; }

  const offs = ['device', 'update', 'vuln', 'diff', 'done', 'reset'].map((ev) => feed.on(ev, () => { dirty = true; }));
  const timer = setInterval(() => { if (dirty) { dirty = false; render(); } }, 250);
  render(); dirty = false;
  return { destroy() { clearInterval(timer); offs.forEach((o) => o && o()); link.remove(); host.classList.remove('pg-changes'); } };
}
