// Settings page (build-out, 24 Nov). Every fact from the old inline page is kept; all numbers from feed.meta / feed.state.
export function mount(host, feed, ctx) {
  const { esc, svgIcon, head, fmt, nameOf, roleLabel, fmtWindow } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./settings.css', import.meta.url).href; document.head.appendChild(link);
  let showAll = false;
  const SHOW = 6;
  function render() {
    const m = feed.meta, st = feed.state, devs = feed.devices();
    const nets = ctx.model.networksOf(m, st), fragile = devs.filter((v) => v.fragile);
    const siemOn = m.siem !== 'none';
    const approver = [m.engagement.approver?.name, m.engagement.approver?.role].filter(Boolean).join(', ');
    const allow = m.scope.allow || [];
    const tile = (n, l, cls = '') => `<div class="st-tile ${cls}"><b>${n}</b><span>${l}</span></div>`;
    const strip = `<div class="st-strip">${tile(fmt(allow.length), allow.length === 1 ? 'network found by the scanner' : 'networks found by the scanner')}
      ${tile(fmt(ctx.model.totals(st).devices), (ctx.model.totals(st).devices == null ? 'devices: not checked in this scan' : `${ctx.model.pl(ctx.model.totals(st).devices, 'device', 'devices')} found${st.phase.live ? ' so far' : ''}`))}${tile(fmt(fragile.length), 'never probed, on purpose', 'warn')}
      ${tile(siemOn ? 'Connected' : 'None', 'SIEM, optional add-on', 'txt')}${tile(esc(fmtWindow()), 'approved scan window', 'txt wide')}</div>`;
    const maxN = Math.max(1, ...nets.map((n) => n.devices.length));
    const inC = (ip, c) => { const [b, bits] = c.split('/'), sz = 2 ** (32 - Number(bits)), q = (x) => x.split('.').reduce((a, y) => a * 256 + Number(y), 0); return /^\d+\.\d+\.\d+\.\d+$/.test(ip) && Math.floor(q(ip) / sz) === Math.floor(q(b) / sz); };
    const extDevs = devs.filter((v) => v.service === 'external');
    const netRows = allow.length ? allow.map((c) => { const n = nets.find((x) => x.cidr === c); const pub = extDevs.filter((v) => inC(v.ip, c)).length; const k = n ? n.devices.length : 0;   // public-range devices are counted once, in the Internet-facing row (review 2)
      return `<div class="form-row two"><div class="st-net"><b class="mono">${esc(c)}</b><span class="muted">${pub ? `approved public range · its ${fmt(pub)} internet-facing device${pub === 1 ? '' : 's'} are counted below` : `found automatically · ${k ? `${fmt(k)} devices` : st.phase.live ? 'no devices yet' : 'no devices found'}`}</span>
        <span class="st-bar" aria-hidden="true"><i style="width:${Math.round(k / maxN * 100)}%"></i></span></div>
        <button class="switch" role="switch" aria-checked="true" aria-label="Scan ${esc(c)}" data-soon="Leaving a network out narrows the scan; it needs no new approval."></button></div>`; }).join('')
      : `<p class="muted">${st.phase.live ? 'No networks found yet. The scanner finds them when it runs.' : 'No networks were found in this scan.'}</p>`;
    const ext = nets.find((n) => n.id === 'external'), oth = nets.find((n) => n.id === 'other');
    const fr = (showAll ? fragile : fragile.slice(0, SHOW)).map((v) => `<div class="form-row two st-fr"><div><span class="st-lock" title="Added by the scanner. It cannot be removed.">${svgIcon('lock')}</span><button class="linkish" data-dev="${esc(v.id)}"><b>${esc(nameOf(v))}</b></button>${nameOf(v) !== v.ip ? ` <span class="mono steel">${esc(v.ip)}</span>` : ''}</div><span class="chip">${esc(roleLabel(v))}</span></div>`).join('')
      || '<p class="muted">None found.</p>';
    host.innerHTML = `<div class="page pg-settings">${head('Settings', 'How this site is scanned. You never type a range: the scanner finds its networks itself.')}
      ${strip}
      <div class="grid2">
        <section class="panel"><div class="panel-h"><h2>Networks found</h2><span class="chip">No typing needed</span></div><div class="panel-b">
          ${netRows}${oth ? `<div class="form-row two"><div class="st-net"><b>Other addresses</b><span class="muted">${fmt(oth.devices.length)} device${oth.devices.length === 1 ? '' : 's'} in no listed network</span></div></div>` : ''}${ext ? `<div class="form-row two"><div class="st-net"><b>Internet-facing</b><span class="muted">${fmt(ext.devices.length)} public service${ext.devices.length === 1 ? '' : 's'} · only addresses you approved</span></div><span class="chip">Approved</span></div>` : ''}
          <p class="muted st-note">Switching a network off narrows the scan and needs no new approval. Adding one is never typed: if the scanner finds it, it appears here.</p></div></section>
        <section class="panel"><div class="panel-h"><h2>Authorisation</h2></div><div class="panel-b">
          <div class="form-row"><label>Approved by</label><div>${esc(approver) || '<span class="muted">Not set</span>'}</div></div>
          <div class="form-row"><label>Window</label><div>${esc(fmtWindow())}</div></div>
          <div class="form-row"><label>Scans run only</label><div>Inside this window, on the networks listed here</div></div></div></section>
        <section class="panel"><div class="panel-h"><h2>Devices we never probe</h2><span class="chip">${fmt(fragile.length)} found</span></div><div class="panel-b">
          <p class="steel st-lead">Fragile devices are found but never probed. The scanner detects them itself; you can add more, never remove its own.</p>
          ${fr}
          ${fragile.length > SHOW ? `<button class="btn small ghost" data-more>${showAll ? 'Show fewer' : `Show all ${fmt(fragile.length)}`}</button> ` : ''}
          <button class="btn small soon" data-soon="Adds a device to the never-probe list. You can only add; the scanner's own entries stay.">${svgIcon('lock')}Add a device</button></div></section>
        <section class="panel"><div class="panel-h"><h2>Scanning</h2></div><div class="panel-b">
          ${ctx.lan ? '' : '<div class="form-row"><label>Simple scan</label><div>One click on safe defaults <span class="muted">· the button at the top of every page</span></div></div>'}
          <div class="form-row"><label>Scan speed</label><div>Automatic <span class="muted">· adapts to your network.${ctx.lan ? '' : ' Speed controls live only in the analyst portal.'}</span>${ctx.lan ? '' : ' <a class="linkish" href="#/analyst">Analyst portal</a>'}</div></div>
          <div class="form-row"><label>Fragile devices</label><div>Left alone, on purpose</div></div></div></section>
        <section class="panel"><div class="panel-h"><h2>SIEM connection</h2><span class="chip">Optional add-on</span></div><div class="panel-b">
          <div class="form-row"><label>Status</label><div><span class="st-dot ${siemOn ? 'on' : ''}"></span>${siemOn ? 'Connected, read-only' : 'None'}</div></div>
          <p class="muted st-note">Everything works without it. A SIEM only adds context; its logs never leave your network.</p>
          <button class="btn small soon" data-soon="Connecting a SIEM needs its address and a read-only account. It stays optional.">Connect a SIEM</button></div></section>
        <section class="panel"><div class="panel-h"><h2>Logged-in scan</h2><span class="chip">Not set up</span></div><div class="panel-b">
          <p class="steel st-lead">Scans here look at devices from the network, without signing in. A logged-in scan reads installed software and patches from inside each device and finds much more.</p>
          <p class="muted st-note">Next: it needs a read-only login that you create for the scanner. Its password is never shown here.</p></div></section>
        <section class="panel"><div class="panel-h"><h2>Cloud accounts</h2><span class="chip">Not connected</span></div><div class="panel-b">
          <p class="steel st-lead">No cloud account is connected, so this console checks nothing inside your cloud services.</p>
          <p class="muted st-note">Next: the outside scan comes first; reading a cloud account later needs a read-only login you create.</p></div></section>
        <section class="panel"><div class="panel-h"><h2>Users and access</h2></div><div class="panel-b">
          <p class="muted st-lead">Choose who can scan and who can only view.</p>
          <button class="btn small soon" data-soon="Invite people and choose who can scan and who can only view.">Manage users</button></div></section>
      </div></div>`;
  }
  const onClick = (e) => { if (e.target.closest('[data-more]')) { showAll = !showAll; render(); } };
  host.addEventListener('click', onClick);
  let last = '', timer = 0;
  const sig = () => feed.devices().length + '|' + feed.devices().filter((v) => v.fragile).length;
  const tick = () => { if (timer) return; timer = setTimeout(() => { timer = 0; const s = sig(); if (s !== last) { last = s; render(); } }, 250); };
  const offs = ['reset', 'device'].map((ev) => feed.on(ev, ev === 'reset' ? () => { last = sig(); render(); } : tick));
  last = sig(); render();
  return { destroy() { offs.forEach((o) => o()); clearTimeout(timer); host.removeEventListener('click', onClick); link.remove(); } };
}
