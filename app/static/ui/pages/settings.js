// Settings page (build-out 24 Nov; B1 design 3, frames design-round5-pages/04-settings*.png, carbon). Read only: how this site is
// scanned. A strip of five figures, then three columns: what we scan and what we leave alone (networks the scanner found,
// never touched, devices we never probe), who approved it and how it runs (authorisation, scanning, SIEM), and what this
// console cannot see yet (logged-in scan, cloud accounts, users). Every number from feed.meta / feed.state; nothing typed.
export function mount(host, feed, ctx) {
  // F3 (pen 30 Nov, N3 ruling a): the frame's own hold (PAGE_CTX): a Stop stopping or not confirmed, or the first slot read not answered yet
  const held = () => Boolean(ctx?.stopFailed?.() || ctx?.stopping?.() || (typeof ctx?.slotRead === 'function' && !ctx.slotRead()));
  const { esc, svgIcon, fmt, nameOf, roleLabel, fmtWindow } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./settings.css', import.meta.url).href; document.head.appendChild(link);
  let showAll = false;
  const SHOW = 3;
  const sec = (title, tag, body, cls = '') => `<section class="panel st-sec${cls ? ` ${cls}` : ''}"><div class="panel-h"><h2>${title}</h2>${tag}</div><div class="panel-b">${body}</div></section>`;
  const row = (k, v) => `<div class="st-row"><span class="k">${k}</span><span class="v">${v}</span></div>`;
  const addr = (c) => (String(c).endsWith('/32') ? String(c).slice(0, -3) : String(c));
  function render() {
    const m = feed.meta, st = feed.state, devs = feed.devices();
    const nets = ctx.model.networksOf(m, st), fragile = devs.filter((v) => v.fragile);
    // b (pen ruling): only a carried SIEM word reads Connected; 'none' reads None; a missing or empty one reads "Not read"
    const siemKnown = typeof m.siem === 'string' && m.siem !== '', siemOn = siemKnown && m.siem !== 'none';
    const siemWord = !siemKnown ? 'Not read' : siemOn ? 'Connected' : 'None';
    // SHOULD 1 (review e613917c) and its b round (fix-reader on 0e89ec9b): unknown is never "Not set". The feed cannot tell no
    // engagement from an engagement file that could not be read (feedview: None, or an id with a null window; feed.js: {}), so with
    // no id or no window, Approved by, the Window row and the strip's tile all read "Not read" (fail closed). An approver the feed
    // does not carry (no approver field: the LAN feed never does; loopback carries name + role since NEXT 175) reads "Not read"; only a carried empty value ('' or one with no
    // name and no role) reads "Not set"
    const eng = m.engagement || {}, ap = eng.approver;
    const engUnread = !eng.id || !eng.from;
    const apText = typeof ap === 'string' ? ap : ap && typeof ap === 'object' ? [ap.name, ap.role].filter(Boolean).join(', ') : null;
    const approver = engUnread ? null : apText;
    const UNREAD = '<span class="muted">Not read</span>', NOTSET = '<span class="muted">Not set</span>';
    const windowText = engUnread ? 'Not read' : fmtWindow();
    // SAFETY UI polish #16 (28 Nov; UI-EFFORT-1 authorisation words): a free run (D-24a, no engagement) is authorised by a one-time
    // acknowledgement, not by an approver with a window. The feed carries the one sentence the report cover and the run page print
    // (scanengine.acktext), the run's recorded free-run limit (run.json free_run_hours, else today's FREE_RUN_MAX with
    // free_run_hours_recorded false, NEXT 236) and the one range the run scanned
    // inside the acknowledged network (never the site's current allow list: reviews 44de95f1 SHOULD 2, ecfda1d0 SHOULD). Only with no engagement id and that
    // record; without it (the LAN view, a missing or unreadable record) every row reads "Not read" as before (fail closed)
    const free = !eng.id && m.authorisation ? m.authorisation : null;
    // NEXT 236: free_run_hours is the limit the run started under only when free_run_hours_recorded is true (feed.js: exact true),
    // said as this run's own limit (review b5aa8bdd SHOULD-1: never as today's rule for every free run);
    // an older run carries today's limit, said as today's, with "the limit at the time was not recorded" (display only)
    const allow = m.scope.allow || [], deny = m.scope.deny;           // deny: the site's never-touched list (the LAN feed does not carry it)
    const known = m.scope_known === true;                               // T06b: an unreadable scope is unknown, never "0 networks" (review B1-settings MUST 1)
    const NA = 'Not available: the scope file could not be read.';
    const nDev = ctx.model.totals(st).devices;
    const nFrag = nDev == null ? '—' : fmt(fragile.length);          // no device count yet: the fragile count is not checked either, never 0
    const tile = (n, l, cls = '') => `<div class="st-tile ${cls}"><b>${n}</b><span>${l}</span></div>`;
    const strip = `<div class="st-strip">${known ? tile(fmt(allow.length), allow.length === 1 ? 'network found by the scanner' : 'networks found by the scanner') : tile('—', 'networks: not available')}
      ${tile(fmt(ctx.model.totals(st).devices), (nDev == null ? (st.phase.live || held() ? 'devices: not checked yet' : 'devices: not checked in this scan') : `${ctx.model.pl(ctx.model.totals(st).devices, 'device', 'devices')} found${st.phase.live ? ' so far' : ''}`))}${tile(nFrag, 'never probed, on purpose', 'frag')}
      ${tile(siemWord, 'SIEM, optional add-on', 'txt')}${free ? tile('None set', free.free_run_hours_recorded ? `scan window · this free run's limit ${free.free_run_hours} h` : `scan window · a free run now stops after ${free.free_run_hours} h (limit at the time not recorded)`, 'txt wide') : tile(esc(windowText), 'approved scan window', 'txt wide')}</div>`;
    const maxN = Math.max(1, ...nets.map((n) => n.devices.length));
    const inC = (ip, c) => { const [b, bits] = c.split('/'), sz = 2 ** (32 - Number(bits)), q = (x) => x.split('.').reduce((a, y) => a * 256 + Number(y), 0); return /^\d+\.\d+\.\d+\.\d+$/.test(ip) && Math.floor(q(ip) / sz) === Math.floor(q(b) / sz); };
    const extDevs = devs.filter((v) => v.service === 'external');
    const netRows = !known ? `<p class="muted st-note">${NA}</p>` : allow.length ? allow.map((c) => { const n = nets.find((x) => x.cidr === c); const pub = extDevs.filter((v) => inC(v.ip, c)).length; const k = n ? n.devices.length : 0;   // public-range devices are counted once, in the Internet-facing row (review 2)
      return `<div class="st-netrow"><div class="st-net"><b class="mono">${esc(c)}</b><span class="muted">${pub ? `approved public range · its ${fmt(pub)} internet-facing device${pub === 1 ? '' : 's'} are counted below` : `found automatically · ${k ? `${fmt(k)} devices` : st.phase.live ? 'no devices yet' : 'no devices found'}`}</span>
        <span class="st-bar" aria-hidden="true"><i style="width:${Math.round(k / maxN * 100)}%"></i></span></div>
        <button class="switch" role="switch" aria-checked="true" aria-label="Scan ${esc(c)}" data-soon="Leaving a network out narrows the scan; it needs no new approval."></button></div>`; }).join('')
      : `<p class="muted st-note">${st.phase.live ? 'No networks found yet. The scanner finds them when it runs.' : 'No networks were found in this scan.'}</p>`;
    const ext = nets.find((n) => n.id === 'external'), oth = nets.find((n) => n.id === 'other');
    const nets3 = `${netRows}${known && oth ? `<div class="st-netrow"><div class="st-net"><b>Other addresses</b><span class="muted">${fmt(oth.devices.length)} device${oth.devices.length === 1 ? '' : 's'} in no listed network</span></div></div>` : ''}${ext ? `<div class="st-netrow"><div class="st-net"><b>Internet-facing</b><span class="muted">${fmt(ext.devices.length)} public service${ext.devices.length === 1 ? '' : 's'} · only addresses you approved</span></div><span class="chip">Approved</span></div>` : ''}
      <p class="muted st-note">Switching a network off narrows the scan and needs no new approval. Adding one is never typed: if the scanner finds it, it appears here.</p>`;
    // never touched: the site's deny list, as written; it wins over every network that is switched on
    const allAddr = Array.isArray(deny) && deny.every((c) => String(c).endsWith('/32'));
    const lanNoDeny = ctx.lan && known && !Array.isArray(deny), noDeny = !known || (!ctx.lan && !Array.isArray(deny));
    const denyTag = !Array.isArray(deny) || !known ? '<span class="chip">—</span>' : `<span class="chip">${deny.length ? `${fmt(deny.length)} ${allAddr ? ctx.model.pl(deny.length, 'address', 'addresses') : ctx.model.pl(deny.length, 'entry', 'entries')}` : 'none'}</span>`;
    const denyRows = noDeny ? `<p class="muted st-note">${NA} Nothing is assumed untouched.</p>`
      : lanNoDeny ? '<p class="muted st-note">This view does not list them: the never-touched list is kept on the console that runs the scans.</p>'
      : deny.length ? deny.map((c) => `<div class="st-deny"><span class="mono">${esc(addr(c))}</span><span class="muted">never touched · from the site's list</span></div>`).join('')
        : '<p class="muted st-note">None yet. Addresses the client asks us to skip go here; every scan skips them, whatever else it is told.</p>';
    const never = `${denyRows}<p class="muted st-note">Never touched wins: an address on this list is skipped even inside a network that is switched on.</p>`;
    // Swayam 29 Nov (real scan): each device says WHY it is never probed and what it looks like, from the signature the scanner
    // matched (feed scope.fragile_why / fragile_sig, the analyst feed only; scope.js reads the same map). Without the map (the LAN
    // view, an older console) the row keeps the device's own type and no reason, so a scanner find is never called the site's;
    // with it, a device with no entry is on the site's own fragile list
    const sc = m.scope || {}, whys = sc.fragile_why && typeof sc.fragile_why === 'object' && !Array.isArray(sc.fragile_why) ? sc.fragile_why : null;
    const reasonOf = whys ? ctx.model.fragileReasons(sc) : () => null;   // the site's own list wins (review 3109a2d2 SHOULD 3; model.js)
    const fw = (v) => { const r = reasonOf(v); return r && !r.site ? r : null; };
    const mine = whys ? fragile.filter((v) => fw(v)) : [], byScanner = whys ? mine.length : null, failed = mine.filter((v) => fw(v).fallback).length;
    const fr = (showAll ? fragile : fragile.slice(0, SHOW)).map((v) => { const f = fw(v);
      const why = !whys ? '' : f ? `<span class="st-why steel" title="${esc(`The scanner's reason: ${f.raw}`)}">${esc(f.why)}</span>` : '<span class="st-why steel">On the site\'s fragile list</span>';
      return `<div class="st-fr"><span class="st-lock" ${whys && !f ? 'title="On the site\'s fragile list."' : 'title="Added by the scanner. It cannot be removed."'}>${svgIcon('lock')}</span><div><button class="linkish" data-dev="${esc(v.id)}"><b>${esc(nameOf(v))}</b></button>${nameOf(v) !== v.ip ? ` <span class="mono steel">${esc(v.ip)}</span>` : ''}${why}</div><span class="chip frag"${f && f.type ? ' title="A guess from its open ports, ping reply or network card maker"' : ''}>${esc((f && f.type) || roleLabel(v))}</span>${v.unknown_why ? `<span class="st-why steel">${esc(v.unknown_why)}</span>` : ''}</div>`; }).join('')
      || `<p class="muted st-note">${nDev == null && !st.phase.live ? 'None found.' : 'None found yet. The scanner marks a device fragile itself, while it scans.'}</p>`;
    // Swayam 29 Nov: "did we type these IPs?": nobody did; said only when the reasons say so (all, some or, without the map, nothing new)
    // Swayam 29 Nov: "did we type these IPs?": nobody did; said only when the reasons say so (all, some or, without the map, nothing).
    // review 3109a2d2 MUST 2: a device marked because the check could not finish is said apart, never "judged from its ports"
    const judged = ', from open ports, ping replies and network card makers';
    const how = !failed ? judged : `${failed === byScanner ? '' : judged}; ${fmt(failed)} only because its check could not finish, so ${failed === 1 ? 'it is' : 'they are'} left alone to be safe`;
    const tail = ' It lists their open ports, then sends them no version, web, TLS, SMB or SSH probe, the probes that can make such devices fail.';
    // review 3af63acb NIT 1: when every one was marked because the check could not run, say that plainly, not "marked all N … N only because"
    const allFailed = byScanner && failed === byScanner;
    const found = byScanner == null || !byScanner ? '' : allFailed && byScanner === fragile.length
      ? `<p class="st-lead">Nobody typed these in: the scanner's check could not finish, so it left ${byScanner === 1 ? 'this device' : `all ${fmt(byScanner)}`} alone to be safe.${tail}</p>`
      : byScanner === fragile.length
      ? `<p class="st-lead">Nobody typed these in: the scanner marked ${byScanner === 1 ? 'this device' : `all ${fmt(byScanner)}`} itself${how}.${tail}</p>`
      : `<p class="st-lead">The scanner marked ${fmt(byScanner)} of these itself${how}; the rest are on the site's fragile list.${tail}</p>`;
    const probe = `<p class="steel st-lead">Fragile devices are found but never probed. The scanner detects them itself; you can add more, never remove its own.</p>${found}
      ${fr}
      <div class="st-acts">${fragile.length > SHOW ? `<button class="btn small ghost" data-more>${showAll ? 'Show fewer' : `Show all ${fmt(fragile.length)}`}</button>` : ''}
      <button class="btn small soon" disabled title="Adds a device to the never-probe list. You can only add; the scanner's own entries stay." data-soon="Adds a device to the never-probe list. You can only add; the scanner's own entries stay.">${svgIcon('lock')}Add a device</button></div>`;
    host.innerHTML = `<div class="page pg-settings"><div class="st-head"><h1>Settings</h1><p>How this site is scanned. You never type a range: the scanner finds its networks itself.</p></div>
      ${strip}
      <div class="st-cols">
        <div class="st-col"><p class="st-kick">What we scan, and what we leave alone</p>
          ${sec('Networks found', '<span class="chip">No typing needed</span>', nets3)}
          ${sec('Never touched', denyTag, never)}
          ${sec('Devices we never probe', `<span class="chip frag">${nFrag} found</span>`, probe, 'grow')}</div>
        <div class="st-col"><p class="st-kick">Who approved it, and how it runs</p>
          ${sec('Authorisation', '', free ? `${row('Authority', esc(free.sentence))}${row('Window', free.free_run_hours_recorded ? `None set: this free run's limit is ${free.free_run_hours} hours` : `None set: a free run now stops after ${free.free_run_hours} hours (the limit at the time was not recorded)`)}${row('This scan', `${st.phase.live ? 'Running' : 'Ran'} only on ${esc(free.cidr)}, ${free.cidr === free.acknowledged ? 'the network acknowledged' : `inside the acknowledged ${esc(free.acknowledged)}`}${free.free_run_hours_recorded ? `, for ${free.free_run_hours} hours at most` : '; the limit at the time was not recorded'}`)}`
            : `${row('Approved by', approver == null ? UNREAD : approver ? esc(approver) : NOTSET)}${row('Window', engUnread ? UNREAD : esc(windowText))}${row('Scans run only', engUnread ? 'Only within what was approved, on the networks listed here' : 'Inside this window, on the networks listed here')}`)}
          ${sec('Scanning', '', `${ctx.lan ? '' : row('Simple scan', 'One click on safe defaults <span class="muted">· the button at the top of every page</span>')}
            ${row('Scan speed', `Automatic <span class="muted">· adapts to your network.${ctx.lan ? '' : ' Speed controls live only in the analyst portal.'}</span>${ctx.lan ? '' : ' <a class="linkish" href="#/analyst">Analyst portal</a>'}`)}
            ${row('Fragile devices', 'Left alone, on purpose')}`)}
          ${sec('SIEM connection', '<span class="chip">Optional add-on</span>', `${row('Status', `<span class="st-dot ${siemOn ? 'on' : ''}"></span>${siemOn ? 'Connected, read-only' : siemWord}`)}
            <p class="muted st-note">Everything works without it. A SIEM only adds context; its logs never leave your network.</p>
            <button class="btn small soon" data-soon="Connecting a SIEM needs its address and a read-only account. It stays optional.">Connect a SIEM</button>`, 'grow')}</div>
        <div class="st-col"><p class="st-kick">What this console cannot see yet</p>
          <section class="panel st-sec st-nsy"><div class="panel-h"><h2>Logged-in scan</h2><span class="chip">Not set up</span></div><div class="panel-b">
            <p class="steel st-lead">Scans here look at devices from the network, without signing in. A logged-in scan reads installed software and patches from inside each device and finds much more.</p>
            ${row('Login', '<span class="muted">none</span>')}
            <p class="muted st-note">Next: it needs a read-only login that you create for the scanner. Its password is never shown here.</p></div></section>
          <section class="panel st-sec st-nsy"><div class="panel-h"><h2>The outside scan</h2><span class="chip">Not set up yet</span></div><div class="panel-b">
            <p class="steel st-lead">An outside scan starts from your domain names, finds the names under them from public sources, and checks only the addresses in your approved scope. It is not set up on this console yet.</p>
            <p class="muted st-note">What it will show: names found, the addresses they point to, in scope or not, services that answer, problems found.</p>
            <p class="muted st-note">${ctx.lan ? 'Until it is set up, the network map\'s Internet layer shows only what the inside scan saw.' : 'Next: the outside scan. It needs your domain names, and it checks only addresses you approve. Until then the network map\'s Internet layer shows only what the inside scan saw.'}</p></div></section>
          <section class="panel st-sec st-nsy"><div class="panel-h"><h2>Cloud accounts</h2><span class="chip">Not connected</span></div><div class="panel-b">
            <p class="steel st-lead">No cloud account is connected, so this console checks nothing inside your cloud services.</p>
            <p class="muted st-note">Next: the outside scan comes first; reading a cloud account later needs a read-only login you create.</p></div></section>
          ${sec('Users and access', '', `<p class="muted st-lead">Choose who can scan and who can only view.</p>
            <button class="btn small soon" data-soon="Invite people and choose who can scan and who can only view.">Manage users</button>`, 'grow')}</div>
      </div></div>`;
  }
  const onClick = (e) => { if (e.target.closest('[data-more]')) { showAll = !showAll; render(); } };
  host.addEventListener('click', onClick);
  let last = '', timer = 0;
  const sig = () => feed.devices().length + '|' + feed.devices().filter((v) => v.fragile).length + '|' + held();
  const tick = () => { if (timer) return; timer = setTimeout(() => { timer = 0; const s = sig(); if (s !== last) { last = s; render(); } }, 250); };
  const offs = ['reset', 'device'].map((ev) => feed.on(ev, ev === 'reset' ? () => { last = sig(); render(); } : tick));
  last = sig(); render();
  // F3 follow-up (pen 30 Nov): the frame's stopSignal calls stopChanged() on a Stop or slot change: the tile's held words follow it
  return { stopChanged() { last = ''; render(); }, destroy() { offs.forEach((o) => o()); clearTimeout(timer); host.removeEventListener('click', onClick); link.remove(); } };
}
