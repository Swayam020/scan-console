// Monitoring page (build-out, 24 Nov): a "Soon" feature (Continuous tier). The baseline numbers are this scan's, from feed.state.
import { heldEnd, readSlot } from './unconfirmed.js';

export function mount(host, feed, ctx) {
  const { esc, svgIcon, head, fmt, fmtWindow, soonBanner } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./monitoring.css', import.meta.url).href; document.head.appendChild(link);
  const RULES = [['A new device joins the network', 'devices'], ['A new open port', 'ports'], ['A new critical or high vulnerability', 'vuln'], ['A vulnerability is added to the known-exploited list', 'vuln'], ['A certificate expires within 30 days', 'cert'], ['A device stops answering', 'devices']];
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  // P2b (UI-TABS-26N, detection gap): which devices a monitoring system watches, from the scan's own agent check. The SIEM is
  // an optional add-on (Swayam 20 Nov): with none connected this says so plainly, never a zero or a gap.
  function gapHTML() {
    const a = feed.state.counts?.agents || {}, lan = feed.state.counts?.lan_devices ?? 0;
    const connected = feed.meta.siem === 'connected';
    // a missing count is "—", never a zero (pen nit, 4c320839)
    const body = !connected
      ? '<p class="steel">No monitoring system is connected, so this scan did not check which devices one watches. Everything else here works without one.</p>'
      : `<div class="mo-nums">${[[a.active, 'watched and reporting'], [a.silent, 'watched but silent'], [a.unknown, 'agent installed, status unknown'], [a.absent, 'not watched'], [a.not_checked, 'not checked']]
        .map(([n, l]) => `<div><b class="${n == null ? 'mo-nc' : ''}">${n == null ? '—' : fmt(n)}</b><span>${l}</span></div>`).join('')}</div><p class="quiet">Of ${fmt(lan)} ${ctx.model.pl(lan, 'device', 'devices')} on the inside networks, from this scan.</p>`;
    return `<section class="panel mo-gap"><div class="panel-h"><h2>Seen by your monitoring</h2><span class="chip">${connected ? 'From this scan' : 'Not connected'}</span></div><div class="panel-b">${body}</div></section>`;
  }
  function render() {
    const t = ctx.model.totals(feed.state), live = feed.state.phase.live, ran = ctx.model.matchingRan(feed.state) && !ctx.model.noneChecked(feed.state), rs = feed.state.run.state,   // NEXT 257: no device checked: 'Not checked', never 0
      // SAFETY (pen 28 Nov 01:xx): while a Stop is out (not confirmed, or stopping) and before the first slot read, the Stop's
      // held word, never the run's own (a failed stop's run can read stopped, done or partial while its tools run on)
      held = heldEnd(ctx),
      // the baseline words follow the end state: only done, partial and imported are a baseline
      baseWord = held || (live ? 'This scan is still running' : ['stopped', 'interrupted'].includes(rs) ? 'Stopped part way: not a full baseline' : ['failed', 'unreadable'].includes(rs) ? 'Did not finish: not a full baseline' : ctx.model.noneChecked(feed.state) ? 'No device was fully checked: not a full baseline' : 'This scan is the baseline');   // NEXT 261 (2)
    const kevOff = ran && ctx.model.kevNotChecked(feed.meta.knowledge_base, t.kev);   // NEXT 354 M2: no CISA list in the KB: not checked, never 0
    const base = [[t.devices, ctx.model.pl(t.devices, 'device', 'devices')], [t.ports, `open ${ctx.model.pl(t.ports, 'port', 'ports')}`], [ran ? t.matches : live ? 'Not yet' : 'Not checked', `vulnerability ${ctx.model.pl(t.matches, 'match', 'matches')}`], [ran && kevOff ? 'Not checked' : ran ? t.kev : live ? 'Not yet' : 'Not checked', kevOff ? `known exploited (${ctx.model.KEV_MISSING_LOWER})` : 'known exploited']];
    const loop = [['monitor', 'Scan again', 'On the schedule you set, inside the approved window.'], ['changes', 'Compare', 'Against the last scan: new devices, ports and vulnerabilities.'], ['lock', 'Alert', 'One alert per change, to the people you choose.']];
    host.innerHTML = `<div class="page pg-monitoring">${head('Monitoring', 'Scans that repeat on their own, and an alert when something changes.')}
      ${soonBanner('monitor', 'Not set up yet: planned (the Continuous tier)', 'Scheduled scans run only inside the approved window, skip fragile devices and log each window. The first scheduled scan at a site needs your OK.')}
      <div class="mo-loop" aria-label="How monitoring works">${loop.map(([ic, h, p], i) => `<div class="mo-node"><span class="mo-ic">${svgIcon(ic)}</span><div><h3>${h}</h3><p>${p}</p></div></div>${i < 2 ? '<span class="mo-arrow" aria-hidden="true"></span>' : ''}`).join('')}</div>
      <section class="panel mo-base"><div class="panel-h"><h2>What it would compare against</h2><span class="chip">${esc(baseWord)}</span></div>
        <div class="mo-nums">${base.map(([n, l]) => `<div><b class="${typeof n === 'string' ? 'mo-nc' : ''}">${typeof n === 'string' ? n : fmt(n)}</b><span>${l}</span></div>`).join('')}<div class="mo-none"><b>None yet</b><span>changes since the baseline</span></div></div></section>
      <div class="grid2"><section class="panel"><div class="panel-h"><h2>Schedule</h2><button class="btn small soon" data-soon="Pauses every scheduled scan for this site. Needs monitoring to be connected.">Pause all</button></div><div class="panel-b">
        <div class="mo-week" aria-label="Week, nothing scheduled yet">${DAYS.map((d) => `<div class="mo-day"><span>${d}</span><i></i></div>`).join('')}</div>
        <div class="form-row"><label>This site</label><div class="muted">Not scheduled yet</div></div>
        <div class="form-row"><label>Approved window</label><div class="steel">${esc(fmtWindow())}</div></div>
        <div class="form-row"><label>Fragile devices</label><div>Skipped, as in every scan</div></div>
        <div style="margin-top:12px"><button class="btn small primary" data-soon="Adds a daily, weekly or monthly schedule inside the approved window. The first scheduled scan at a site needs your OK.">Add a schedule</button></div></div></section>
      <section class="panel"><div class="panel-h"><h2>Alert me when</h2><span class="chip">All off until connected</span></div><div class="panel-b">${RULES.map(([r], i) => `<div class="form-row two"><label class="plain">${r}</label><button class="switch" role="switch" aria-checked="false" aria-label="${r}" data-soon="Alerts are sent by email once monitoring is connected. It needs a repeating scan to compare against."></button></div>`).join('')}
        <div class="form-row"><label>Send alerts to</label><div class="muted">Email (needs a mail account) · one alert per change</div></div>
        <div style="margin-top:12px"><button class="btn small soon" data-soon="Sends a test alert to the chosen email. Needs a mail account.">Send a test alert</button></div></div></section></div>
      ${gapHTML()}
      <section class="panel mo-feed"><div class="panel-h"><h2>Alerts</h2></div><div class="panel-b"><p class="steel">No alerts yet. When a repeating scan finds a change, it is listed here with the device, what changed and when.</p></div></section></div>`;
  }
  let last = '', timer = 0;
  const sig = () => { const t = ctx.model.totals(feed.state), g = feed.state.counts?.agents || {}; return [heldEnd(ctx), JSON.stringify(feed.meta.knowledge_base ?? null), t.devices, t.ports, t.matches, t.kev, feed.state.phase.live, ctx.model.matchingRan(feed.state), g.active, g.silent, g.unknown, g.absent, g.not_checked].join('|'); };
  const tick = () => { if (timer) return; timer = setTimeout(() => { timer = 0; const s = sig(); if (s !== last) { last = s; render(); } }, 250); };
  const offs = ['reset', 'device', 'vuln', 'update', 'run'].map((ev) => feed.on(ev, ev === 'reset' ? () => { last = sig(); render(); } : tick));
  const redraw = () => { last = sig(); render(); };
  last = sig(); render();
  const unslot = readSlot(ctx, redraw);   // the slot's read moves the held word (as every page that says an end word)
  return { destroy() { unslot(); offs.forEach((o) => o()); clearTimeout(timer); link.remove(); }, stopChanged() { redraw(); unslot.again(); } };
}
