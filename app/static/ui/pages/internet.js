// pages/internet.js: Internet-facing (UI-TABS-26N, UI-PICKS-26N option A): what the internet can see of this organisation.
// Today no outside scan exists on this console (X1's names are not in the feed yet: `external` is null), so the page says so
// and what it will show, with the one real figure there is: the devices this scan found on approved public addresses
// (the external scanner's own records, service 'external'). Option B (names, addresses, scope, services) lands with X1.
export function mount(host, feed, ctx) {
  const { esc, fmt, svgIcon } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./internet.css', import.meta.url).href; document.head.appendChild(link);
  let last = '';
  function render() {
    const ext = feed.devices().filter((v) => v.service === 'external'), live = feed.state.phase.live;
    const seen = ext.length
      ? `<p class="steel">This scan found ${fmt(ext.length)} ${ctx.model.pl(ext.length, 'device', 'devices')} on the public addresses you approved:</p>
         <ul class="in-list">${ext.map((v) => `<li><button class="linkish" data-dev="${esc(v.id)}"><b>${esc(ctx.ui.nameOf(v))}</b></button> <span class="muted">${v.open_ports ? `${fmt(v.open_ports)} open ${ctx.model.pl(v.open_ports, 'port', 'ports')}` : 'no open port found'}</span></li>`).join('')}</ul>`
      : `<p class="steel">${live ? 'None found yet in this scan.' : 'This scan found no device on approved public addresses.'}</p>`;
    const html = `<div class="page pg-internet"><div class="page-head"><div><h1>Internet-facing</h1><p>What the internet can see of this organisation: its names, the addresses they point to, and what answers there.</p></div></div>
      <section class="panel in-one"><span class="es-ring" aria-hidden="true">${svgIcon('globe')}</span><h2>No internet-facing scan yet</h2>
        <p class="steel">An outside scan starts from your domain names, finds the names under them from public sources, and checks only the addresses in your approved scope. It is not set up on this console yet.</p>
        <p class="quiet">What this page will show: names found · the addresses they point to · in scope or not · services that answer · problems found</p></section>
      <section class="panel"><div class="panel-h"><h2>Seen from the inside scan</h2></div><div class="panel-b">${seen}</div></section></div>`;
    if (html !== last) { last = html; host.innerHTML = html; }
  }
  const offs = ['reset', 'device', 'update'].map((ev) => feed.on(ev, render));
  render();
  return { destroy() { offs.forEach((o) => o()); link.remove(); } };
}
