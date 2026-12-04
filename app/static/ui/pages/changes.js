import { said, heldEnd, readSlot, perRun, slotRead } from './unconfirmed.js';
import { words } from './unconfirmed.js';   // NEXT 251 follow-up: a held Stop's why on the not-checked row
import { siteWhere } from './where.js';
// pages/changes.js: Changes. What changed since the previous scan: new devices, devices that are gone, and ports that opened or
// closed. Data: feed.state.diff ({ previous, new[], gone[], changes[{id, opened[], closed[]}] }), the live devices, and the site's
// run list the console already holds (ctx.sites, as History reads it). Never invents a past scan.
// T11b (27 Nov): design round 5's Broadsheet frame (05-changes.png, -running, -empty, -states; paper): a kicker (page · site,
// range · this scan compared with the previous one), a headline from the comparison's own counts with one highlighted phrase,
// the lists ("What changed": new devices, ports changed, no longer found) and "Before and after" beside them. "Versions changed"
// is left out until the feed carries it (pen Q8); the known-vulnerability compare is History's (a link), and "Alert me on
// changes" and "Schedule the next scan" are Not set up yet panels.
export function mount(host, feed, ctx) {
  const { model, ui } = ctx;
  const { esc, sevMark, svgIcon, nameOf, roleLabel } = ui;
  const { deviceMark, deviceStatus, portText } = model;

  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./changes.css', import.meta.url).href;
  document.head.appendChild(link);
  host.classList.add('pg-changes');
  host.innerHTML = '<div class="page"><div id="ch"></div></div>';
  const root = host.querySelector('#ch');
  let dirty = true, last = '';
  const plural = (n, a, b) => `${n} ${n === 1 ? a : b}`;
  const WORDS = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten', 'Eleven', 'Twelve'];
  const numWord = (n) => WORDS[n] || String(n);
  // a run id is its UTC start stamp (YYYYMMDD_HHMM…): the previous scan has no feed of its own here, so its time comes from its id
  const when = (id) => { const m = /^(\d{4})(\d\d)(\d\d)_(\d\d)(\d\d)/.exec(id || ''); return m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5])) : null; };
  const stamp = (id) => { const t = when(id); return t ? t.toLocaleString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }) : ''; };
  const dayOf = (id) => { const t = when(id); return t ? t.toLocaleString('en-IN', { day: 'numeric', month: 'long', timeZone: 'UTC' }) : 'the previous scan'; };
  const shortDay = (id) => { const t = when(id); return t ? t.toLocaleString('en-IN', { day: 'numeric', month: 'short', timeZone: 'UTC' }) : ''; };
  const END = { partial: 'partly finished', stopped: 'stopped', interrupted: 'interrupted', failed: 'failed', unreadable: 'unreadable' };
  const notSetUp = (title, body, next) => `<section class="ch-nsy"><div class="ch-nsy-h"><b>${title}</b><span class="nsy">Not set up yet</span></div><p>${body}</p><p class="quiet">${next}</p></section>`;
  const alertPanel = notSetUp('Alert me on changes', 'Emails you when a new device or a new open port appears.', 'Next: Monitoring (repeating scans, Phase 1) and a mail account. Alerts is its own tab under Monitor.');

  // the site's runs other than this one, from the list the console already holds (no new request): Q7's "no earlier finished scan"
  const siteRuns = () => { const s = (ctx.sites || []).find((x) => x.site === ctx.site); return s ? (s.runs || []).filter((r) => r.id !== ctx.runId) : []; };
  const where = () => siteWhere(ctx, feed);   // Q8: a range said once, as Home's kicker (pages/where.js)
  const head = (kick, h1, lede) => `<p class="ch-kicker">Changes · ${esc(where())}${kick ? ` · ${kick}` : ''}</p><h1 class="ch-h">${h1}</h1><p class="ch-lede">${lede}</p>`;
  // a small before/after pair of bars for the state cards: a dashed "none" when there is no earlier scan to draw
  const pair = (topLab, topSub, nowLab, nowSub, n, label) => `<div class="ch-bars ch-mini" role="img" aria-label="${esc(label)}">
      <div class="ch-bar"><span class="lab">${topLab}<small>${topSub}</small></span><span class="trk none"></span><span class="val quiet">none</span></div>
      <div class="ch-bar"><span class="lab">${nowLab}<small>${nowSub}</small></span><span class="trk"><i class="kept" style="width:${n ? 100 : 0}%"></i></span><span class="val">${n == null ? '—' : ui.fmt(n)}</span></div></div>`;

  function render() {
    const s = feed.state, d = s.diff, live = s.phase.live;
    const lan = feed.devices().filter((v) => v.service !== 'external');
    const nDev = model.totals(s).devices;             // the device count is the snapshot's (totals.devices_found), never counted here
    const nowDay = esc(ui.fmtTime(feed.meta.run.started));
    let html;
    if (!d && live) {
      html = `<div class="ch-grid"><div class="ch-main">${head('this scan is running', 'The comparison appears when this scan finishes.', 'It will show new devices, devices that are gone, and ports newly seen open or no longer seen open since the previous scan.')}
        <section class="ch-ghostlist" aria-hidden="true"><i></i><i></i><i></i></section>
        <p class="steel">${esc([s.phase.text, s.step].filter(Boolean).join(' · '))}${siteRuns().length ? ' The last comparison is in History: <a href="#/history">open History</a>.' : ''}</p></div>
        <aside class="ch-side"><h2>Before and after</h2><p class="steel">Nothing fills in early: the comparison arrives with the analyse step.</p>${alertPanel}</aside></div>`;
    } else if (!d) {
      html = `<div class="ch-grid"><div class="ch-main">${head('', 'The comparison was not made', `${said(ctx) ? said(ctx).change : heldEnd(ctx) ? 'No comparison with an earlier scan is available for this scan.' : ['stopped', 'interrupted'].includes(s.run.state) ? 'This scan stopped before it could be compared with an earlier one.' : 'No comparison with an earlier scan is available for this scan.'} Nothing is listed as new or gone.`)}</div>
        <aside class="ch-side"><h2>Before and after</h2>${pair('No comparison', '', 'This scan', nowDay, nDev, `This scan: ${ui.fmt(nDev)}`)}${heldEnd(ctx) ? `<p class="quiet">${nowDay} · <b class="ch-end">${esc(heldEnd(ctx).charAt(0).toLowerCase() + heldEnd(ctx).slice(1))}</b></p>` : END[s.run.state] ? `<p class="quiet">${nowDay} · <b class="ch-end">${esc(END[s.run.state])}</b></p>` : ''}${alertPanel}</aside></div>`;
    } else if (d.previous == null) {
      const earlier = siteRuns().filter((r) => r.id < (ctx.runId || ''));     // run ids are start stamps: smaller is earlier
      const first = !earlier.length;
      // item 4 #4 (real run): the engine's baseline rule refused scans History still lists and compares; point there, claim no reason
      const listed = earlier.some((r) => ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'].includes(r.state));
      html = `<div class="ch-grid"><div class="ch-main">${first
        ? head('', 'This is the first scan of this network', `There is no earlier scan to compare with, so nothing is listed as new or gone. ${esc(nDev ? `This scan found ${ui.fmt(nDev)} ${nDev === 1 ? 'device' : 'devices'}; the next scan will be compared with it.` : '')}`)
        : head('', 'No earlier finished scan to compare with', `Earlier scans of this network exist, but none could be used as the baseline, so nothing is listed as new or gone. The next finished scan is compared with this one.${listed ? ' History lists the earlier scans and compares two finished ones: <a href="#/history">open History</a>.' : ''}`)}
        ${first ? notSetUp('Schedule the next scan', 'Repeats the scan on a schedule so every change is caught.', 'Next: Monitoring (Phase 1).') : ''}</div>
        <aside class="ch-side"><h2>Before and after</h2>${first ? pair('No earlier scan', '', 'This scan', nowDay, nDev, `This scan: ${ui.fmt(nDev)}`) : pair('Earlier', `${plural(earlier.length, 'scan', 'scans')}, not used`, 'This scan', nowDay, nDev, `This scan: ${ui.fmt(nDev)}`)}${alertPanel}</aside></div>`;
    } else {
      const nw = d.new || [], gone = d.gone || [], chg = d.changes || [];
      const opened = chg.reduce((n, c) => n + (c.opened || []).length, 0), gonePorts = chg.reduce((n, c) => n + (c.closed || []).length, 0), filteredPorts = chg.reduce((n, c) => n + (c.filtered || []).length, 0);
      const openDevs = chg.filter((c) => (c.opened || []).length).length, shutDevs = chg.filter((c) => (c.closed || []).length).length, filteredDevs = chg.filter((c) => (c.filtered || []).length).length;
      // MF1: the LAN copy carries no filtered key (it is folded into closed). Only say the
      // filtered phrase and show its tile when there is one, never a false zero.
      // NIT 1: the noun and the verb agree for one port ("1 port no longer answers (filtered)").
      const filteredNote = filteredPorts > 0 ? ` · ${filteredPorts} ${filteredPorts === 1 ? 'port' : 'ports'} no longer ${filteredPorts === 1 ? 'answers' : 'answer'} (filtered) on ${plural(filteredDevs, 'device', 'devices')}` : '';
      const filteredTile = filteredPorts > 0 ? `<div><b>${filteredPorts}</b><span>${filteredPorts === 1 ? 'port' : 'ports'} no longer ${filteredPorts === 1 ? 'answers' : 'answer'} (filtered) · on ${plural(filteredDevs, 'device', 'devices')}</span></div>` : '';
      // MINOR 2: the same hedge the report carries. A filtered port was open before and gave no
      // reply now; a filter or lost replies can hide an open port, so it is not called closed.
      const filteredCaveat = filteredPorts > 0 ? '<p class="quiet small">A port that no longer answers (filtered) was not seen open in this scan; a filter or lost replies can hide an open port.</p>' : '';
      const now = lan.length, before = Math.max(0, now - nw.length + gone.length), kept = Math.max(0, now - nw.length), max = Math.max(now, before, 1);
      const w = (n) => `${(n / max) * 100}%`;
      const prev = stamp(d.previous), prevDay = dayOf(d.previous), prevShort = shortDay(d.previous);
      const total = nw.length + gone.length + chg.length;
      // the scans between the baseline and this one that the engine did not use (stopped, partly finished, …): said, never hidden
      const skipped = siteRuns().filter((r) => r.id > d.previous && r.id < (ctx.runId || '') && END[r.state]);
      // SAFETY NEXT 183: their end word is run.json's state from the list; this page reads no feed for them, so no stop flag. While
      // runs are held one by one (perRun: LAN, or a stop not confirmed) or before the first slot read, one of them may be a held run
      // (a marker left on an older run), so the line names them by day only, never "stopped" or another end word
      const endOf = (r) => (perRun(ctx) || !slotRead(ctx) ? '' : `${END[r.state]} `);
      const skipLine = skipped.length ? ` ${skipped.map((r) => `The ${endOf(r)}${shortDay(r.id)} scan`).join(', ')} ${skipped.length === 1 ? 'is' : 'are'} not used as the baseline.` : '';
      // the headline: the comparison's own counts, the first phrase highlighted
      const parts = [[nw.length, (n) => `${numWord(n)} new ${n === 1 ? 'device' : 'devices'}`], [opened, (n) => `${numWord(n).toLowerCase()} ${n === 1 ? 'port' : 'ports'} newly seen open`],
        [gone.length, (n) => `${numWord(n).toLowerCase()} ${n === 1 ? 'device' : 'devices'} no longer found`], [gonePorts, (n) => `${numWord(n).toLowerCase()} ${n === 1 ? 'port' : 'ports'} no longer seen open`], [filteredPorts, (n) => `${numWord(n).toLowerCase()} ${n === 1 ? 'port' : 'ports'} no longer ${n === 1 ? 'answers' : 'answer'} (filtered)`]].filter(([n]) => n > 0).map(([n, f]) => f(n));
      // MF1: a versions-only diff (no opened/closed/filtered port) has no part to lead with; never
      // call cap() on an empty list. The LAN shape folds filtered into closed, so it lands here too.
      const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);
      const lead = parts[0] || 'port details changed';
      const h1 = !total ? `Nothing changed since ${esc(prevDay)}.` : `<span class="hl">${esc(cap(lead))}</span>${parts[1] ? ` and ${esc(parts[1])}` : ''} since ${esc(prevDay)}.`;
      const vul = (v) => { const st = deviceStatus(v, s), mk = deviceMark(v);
        return st === 'fragile' ? '<span class="ch-frag">Not probed, on purpose</span>' : st === 'checking' ? '<span class="muted"><span class="live-dot"></span>Being checked</span>' : st === 'not-checked' ? `<span class="muted">${esc(model.notCheckedWord(v, s, words(ctx)?.why))}</span>`
          : mk.level === 'none' ? '<span class="steel">No known vulnerabilities found</span>' : `${sevMark(mk.level)}${model.wordSure(v, mk) ? '' : ' <span class="conf">not confirmed</span>'} ${v.vulns.length ? `<span class="steel">· ${plural(v.vulns.length, 'known vulnerability', 'known vulnerabilities')}</span>` : ''}`; };
      const who = (id) => { const v = feed.device(id), nm = v ? nameOf(v) : id; return `<span class="who"><button class="linkish" data-dev="${esc(id)}">${esc(nm)}</button>${v ? ` <span class="quiet">${esc(roleLabel(v))}${v.unknown_why ? ` — ${esc(v.unknown_why)}` : ''}</span>` : ''}</span><span class="mono addr">${nm === id ? '' : esc(id)}</span>`; };
      const newRows = nw.map((id) => { const v = feed.device(id); return `<li>${who(id)}<span class="what">${v ? vul(v) : ''}</span></li>`; }).join('');
      const chgRows = chg.map((c) => `<li>${who(c.id)}<span class="what ports">${(c.opened || []).map((p) => `<span class="pt open"><b>Newly seen open</b> <span class="mono">${portText(p.port)}</span>${p.product ? ` <span class="quiet">${esc(p.product)}</span>` : ''}</span>`).join('')}${(c.closed || []).map((p) => `<span class="pt shut"><b>No longer seen open</b> <span class="mono">${portText(p.port)}</span>${p.product ? ` <span class="quiet">${esc(p.product)}</span>` : ''}</span>`).join('')}${(c.filtered || []).map((p) => `<span class="pt shut"><b>No longer answers (filtered)</b> <span class="mono">${portText(p.port)}</span>${p.product ? ` <span class="quiet">${esc(p.product)}</span>` : ''}</span>`).join('')}</span></li>`).join('');
      const goneRows = gone.map((id) => `<li><span class="who mono">${esc(id)}</span><span class="addr"></span><span class="what steel">It may be switched off or removed.</span></li>`).join('');
      const section = (label, n, note, rows, none) => `<section class="ch-sec"><div class="ch-sec-h"><span class="ch-label">${label} · ${n}</span><span class="quiet">${note}</span></div>${n ? `<ul>${rows}</ul>` : `<p class="steel ch-none">${none}</p>`}</section>`;
      const counts = [nw.length && plural(nw.length, 'new device', 'new devices'), chg.length && plural(chg.length, 'device whose ports changed', 'devices whose ports changed'), gone.length && plural(gone.length, 'device no longer found', 'devices no longer found')].filter(Boolean).join(' + ');
      html = `<div class="ch-grid"><div class="ch-main">${head(`${nowDay} compared with ${esc(prev)}`, h1, `What changed since the previous scan: new devices, devices that are gone, and ports newly seen open or no longer seen open.${esc(skipLine)}`)}
        <div class="ch-what-h"><h2>What changed</h2><span class="quiet">${total ? `${plural(total, 'change', 'changes')}: ${esc(counts)}` : 'no changes'} · your own networks</span></div>
        ${section('New devices', nw.length, `answered this time, not on ${esc(prevShort)}`, newRows, `None: no device answered this time that did not answer on ${esc(prevShort)}.`)}
        ${section('Ports changed', `${plural(chg.length, 'device', 'devices')}`, `${opened} newly seen open on ${plural(openDevs, 'device', 'devices')} · ${gonePorts} no longer seen open on ${shutDevs}${filteredNote}`, chgRows, 'None: every device kept the same open ports.')}
        ${filteredCaveat}
        ${section('No longer found', gone.length, 'answered last time, not this time', goneRows, `None: every device from the ${esc(prevShort)} scan answered again.`)}
        ${total ? '' : '<p class="ch-same"><b>The network looks the same.</b> Same devices and same open ports as last time. That says nothing about problems inside the devices.</p>'}</div>
        <aside class="ch-side" aria-label="Before and after"><h2>Before and after</h2><p class="steel">${esc(prev)} compared with the later ${nowDay}.</p>
          <div class="ch-bars" role="img" aria-label="${before} devices before, ${now} devices now: ${nw.length} new, ${gone.length} gone">
            <div class="ch-bar"><span class="lab">${esc(prevShort)}<small>previous scan</small></span><span class="trk"><i class="kept" style="width:${w(kept)}"></i><i class="gone" style="width:${w(gone.length)}"></i></span><span class="val">${before}<small> devices</small></span></div>
            <div class="ch-bar"><span class="lab">${esc(shortDay(ctx.runId) || 'This scan')}<small>this scan</small></span><span class="trk"><i class="kept" style="width:${w(kept)}"></i><i class="new" style="width:${w(nw.length)}"></i></span><span class="val">${now}<small> devices</small></span></div></div>
          <div class="ch-key"><span><i class="kept"></i>On both scans</span><span><i class="new"></i>New</span><span><i class="gone"></i>No longer found</span></div>
          <p class="quiet small">Counts cover your own networks only, not the internet-facing scan. The devices in the previous scan are worked out from this comparison.</p>
          <div class="ch-tiles"><div><b>${nw.length}</b><span>${nw.length === 1 ? 'device' : 'devices'} new</span></div><div><b>${gone.length}</b><span>no longer found</span></div>
            <div><b>${opened}</b><span>ports newly seen open · on ${plural(openDevs, 'device', 'devices')}</span></div><div><b>${gonePorts}</b><span>ports no longer seen open · on ${plural(shutDevs, 'device', 'devices')}</span></div>
            ${filteredTile}</div>
          <div class="ch-kv"><div class="ch-kv-h"><b>Known vulnerabilities</b><a href="#/history">Compare any two scans in History</a></div>
            <p class="quiet">New and no-longer-found matches are counted in History's compare, the way History counts them: "no longer found" only on a device the later scan saw again and checked in full, never called fixed.</p></div>
          ${alertPanel}</aside></div>`;
    }
    if (html === last) return; last = html; root.innerHTML = html;
  }

  const offs = ['device', 'update', 'vuln', 'diff', 'done', 'reset'].map((ev) => feed.on(ev, () => { dirty = true; }));
  const timer = setInterval(() => { if (dirty) { dirty = false; render(); } }, 250);
  render(); dirty = false;
  const unslot = readSlot(ctx, () => { last = ''; render(); });   // T08b r2 MUST-1: a stop out on a run this view does not show
  return { destroy() { unslot(); clearInterval(timer); offs.forEach((o) => o && o()); link.remove(); host.classList.remove('pg-changes'); }, stopChanged() { last = ''; render(); unslot.again(); } };   // SAFETY T08b
}
