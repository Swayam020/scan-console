// empty.js: what every page shows before this site's first scan (P2b item 6; Swayam picked option C, UI-FINAL-ONE-26N).
// The dashboard is the signal flow picture in its empty form: the stats strip along the top, every bank and shelf with no
// device, and the gate in the middle as the one action, "Scan this network". Every other page gets the same ring and words
// for its own subject. No number is shown: nothing has been scanned yet. On LAN (the client view) there is no button: the
// security team starts scans from its own console. The button is a [data-scan-now] the frame wires to its Scan button.
import { svgIcon } from './icons.js';
import { LIKELY_WORDS } from './catalog.js';

const BANKS = [['endpoint', 'Endpoints'], ['server', 'Servers'], ['network', 'Network devices'], ['iot', 'Printers, cameras'],
  ['internet', 'Internet-facing'], ['unknown', 'Not identified']];
const SHELVES = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['clean', 'Nothing found'],
  ['dark', 'Left alone on purpose']];
const STRIP = [['devices found', 'after the first scan'], ['vulnerability matches', 'after the first scan'],
  ['known-exploited matches', 'on the CISA KEV list']];   // NEXT 252: no not-confirmed tile (always 0)

// page id -> [title, icon, headline, what the first scan will put here]
const PAGES = {
  devices: ['Devices', 'devices', 'No devices yet', 'The first scan lists every device that answers: what it is, its open ports and the worst problem on it.'],
  vulns: ['Vulnerabilities', 'vulns', 'No vulnerabilities checked yet', 'The first scan matches what each device runs against the public list of known vulnerabilities (CVE).'],
  fix: ['Fix first', 'fix', 'Nothing to fix yet', 'After the first scan, the problems to fix come here, worst first, in plain words.'],
  patching: ['Patching', 'patch', 'No fixes to plan yet', 'The fixes a scan finds are listed here. Applying them needs our device agent, which is not set up yet.'],
  monitoring: ['Monitoring', 'monitor', 'Nothing to watch yet', 'The first scan becomes the baseline. Scheduled scans and alerts are not set up yet.'],
  changes: ['Changes', 'changes', 'No changes yet', 'From the second scan on, this shows what is new, what went away and what changed since the scan before.'],
  internet: ['Internet-facing', 'globe', 'No internet-facing scan yet', 'An outside scan finds the names under your domains and checks only your approved addresses. It is not set up on this console yet.'],
  history: ['History', 'clock', 'No scans yet', 'Every scan of this network is listed here, with a chart across them and a compare of any two.'],
  reports: ['Reports', 'reports', 'No reports yet', 'Each finished scan makes a report you can open here and download as a PDF.'],
  services: ['Services', 'services', 'No scan yet', 'The services list shows what each check covers once a scan has run on this network.'],
  settings: ['Settings', 'settings', 'No scan yet', 'The networks a scan finds, and the devices it must leave alone, show here after the first scan.'],
  analyst: ['Analyst portal', 'analyst', 'No stages to show yet', 'Each stage of a scan, its commands and its log show here once a scan runs.'],
};

const button = (lan) => (lan
  ? '<p class="es-lan">No scan has been run on this network yet. Your security team starts scans from its own console.</p>'
  : `<button class="btn primary es-go" type="button" data-scan-now>${svgIcon('search')}Scan this network</button>`);

const ring = (icon) => `<span class="es-ring" aria-hidden="true">${svgIcon(icon)}</span>`;

function dashboard(lan) {
  const strip = STRIP.map(([l, s]) => `<div class="tot"><span class="n nc-dash">—</span><span class="l">${l}<small>${s}</small></span></div>`);
  strip.splice(2, 0, '<div class="tot"><span class="l">Known vulnerabilities (CVE) by level</span><p class="nc-line">After the first scan.</p></div>');
  const banks = BANKS.map(([ic, l]) => `<li class="es-bank">${svgIcon(ic)}<b>${l}</b><small>—</small></li>`).join('');
  const shelves = SHELVES.map(([k, l]) => `<li class="es-shelf ${k}"><b>${l}</b><small>No devices yet</small></li>`).join('');
  return `<div class="page es-page" data-empty="dashboard">
  <div class="totals es-totals">${strip.join('')}</div>
  <div class="es-dash">
    <section class="panel es-flow" aria-label="Signal flow, before the first scan">
      <div class="es-col"><h2 class="es-h">Found by type</h2><ul class="es-banks">${banks}</ul></div>
      <div class="es-gate">${ring('search')}<h1>No scan of this network yet</h1>${button(lan)}
        <p class="es-hint">Devices flow in from the left as they answer and settle on the right by their worst problem.</p></div>
      <div class="es-col"><h2 class="es-h">Worst level per device</h2><ul class="es-shelves">${shelves}</ul></div>
    </section>
    <aside class="es-rail">
      <section class="panel es-note"><h2>Happening now</h2><p>Nothing yet. Once a scan starts, each device and finding shows up here as it is found.</p></section>
      <section class="panel es-note"><h2>Fix first</h2><p>The things to fix first, worst first, after the first scan.</p></section>
    </aside>
  </div></div>`;
}

// History, Reports and Settings before the first scan (pen 17:4x; frames design-round5-pages 02/03/04-*-empty, card.md
// "Patterns": empty state). Each keeps its page's layout and classes (ui-3's pages/<page>.css, loaded as the pages load it,
// plus empty.css for the dashed outlines), every figure is a dash, and the one action is button(lan). empty.js has no feed: a
// value the page reads from a scan's feed (approver, window, SIEM, the never-touched list) is a dash here, never guessed.
function pageCss(...names) {
  for (const n of names) {
    if (document.querySelector(`link[data-empty-css="${n}"]`)) continue;
    const link = document.createElement('link');
    link.rel = 'stylesheet'; link.href = new URL(n === 'empty' ? './empty.css' : `./pages/${n}.css`, import.meta.url).href; link.dataset.emptyCss = n; document.head.appendChild(link);
  }
}
const LV = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']];

function history(lan) {
  pageCss('history', 'empty');
  const key = LV.map(([k, l]) => `<span class="sev ${k}">${l}</span>`).join('');
  const ghost = '<div class="hi-col"><div class="hi-bar ghost"></div></div>'.repeat(9);
  return `<div class="page pg-history es-page" data-empty="history"><div class="hi-main">
  <div class="hi-head"><p class="hi-kick">History · before the first scan</p><h1>No finished scan of this network yet.</h1><p class="hi-sub">Every scan of this network is listed here, with a chart across them and a compare of any two.</p></div>
  <section><div class="hi-sec-h"><h2>Across finished scans</h2><span class="hi-key">${key}</span></div><div class="hi-chart" aria-hidden="true">${ghost}</div>
    <p class="quiet">Confirmed and likely matches per scan, by level. Hatched: not every step of the scan finished. A dash: it did not check for known vulnerabilities.</p></section>
  <section><div class="hi-sec-h"><h2>Scans</h2><span class="quiet">none yet</span></div><div class="hi-table">
    <table class="t hi-t"><thead><tr><th><span class="sr-only">Compare</span></th><th>Started</th><th>How it ended</th><th class="num">Devices</th><th class="num">Matches</th><th class="num">Known-exploited</th><th class="num">Took</th><th></th></tr></thead></table>
    <p class="steel hi-none">No scan of this network yet. The first one is listed here as it runs.</p><div class="ese-go">${button(lan)}</div></div></section>
  </div><aside class="hi-side"><h2>Compare two scans</h2><p class="steel">Tick two finished scans in the list to compare them.</p><p class="quiet">A compare needs two finished scans of this network; the first one becomes the start of this page.</p></aside></div>`;
}

function reports(lan) {
  pageCss('reports', 'empty');
  return `<div class="pg-reports es-page" data-empty="reports"><div class="page rp-page">
  <header class="rp-head"><p class="rp-kick">Reports · before the first scan</p><h1>No report yet.</h1><p class="rp-sub">Each finished scan makes a report you can open here and download as a PDF.</p></header>
  <section class="rp-card ese-dash" aria-label="This scan's report, before the first scan"><h2 class="ese-h">This scan</h2>
    <p class="steel">Nothing has been scanned on this network yet, so there is nothing to report. The first finished scan puts its report here.</p><div class="ese-go">${button(lan)}</div></section>
  <aside class="rp-prev"><div class="rp-prev-l">Preview · page 1 of the PDF</div><div class="ese-sheet">Page 1 of the report shows here once a scan has finished.</div></aside>
  <div class="rp-low"><section class="rp-scans"><div class="rp-sec-h"><h2>Scans of this site</h2></div><p class="steel">No scan folders yet.</p></section>
    <section class="rp-cover"><h2>What this report checked, and what it did not</h2><p>Said for every report, once a scan has run.</p></section></div>
  <div class="rp-side"><section class="rp-nsy"><div class="rp-nsy-h"><h2>Scheduled reports</h2><span class="rp-chip">Not set up yet</span></div>
      <p>No scheduled reports yet. Once repeating scans are on, each report arrives by email and is kept here.</p><p class="rp-next">Next: needs repeating scans (Monitoring) and a mail account.</p></section>
    <section class="rp-nsy"><div class="rp-nsy-h"><h2>Compliance packs</h2><span class="rp-chip">Not set up yet</span></div>
      <p>A compliance pack maps this scan's findings to a framework you follow; none is mapped today, so this report makes no compliance claim.</p><p class="rp-next">Next: a pack for the framework you follow.</p></section></div>
  </div></div>`;
}

function settings(lan) {
  pageCss('settings', 'empty');
  const tile = (l, cls = '') => `<div class="st-tile ${cls}"><b>—</b><span>${l}</span></div>`;
  const sec = (title, tag, body, cls = '') => `<section class="panel st-sec${cls ? ` ${cls}` : ''}"><div class="panel-h"><h2>${title}</h2>${tag}</div><div class="panel-b">${body}</div></section>`;
  const row = (k, v) => `<div class="st-row"><span class="k">${k}</span><span>${v}</span></div>`;
  const later = '<p class="muted st-note">Read from the site with its first scan.</p>';
  return `<div class="page pg-settings es-page" data-empty="settings"><div class="st-head"><h1>Settings</h1><p>How this site is scanned. You never type a range: the scanner finds its networks itself.</p></div>
  <div class="st-strip">${tile('networks found by the scanner')}${tile('devices: after the first scan')}${tile('never probed, on purpose', 'frag')}${tile('SIEM, optional add-on', 'txt')}${tile('approved scan window', 'txt wide')}</div>
  <div class="st-cols">
    <div class="st-col"><p class="st-kick">What we scan, and what we leave alone</p>
      ${sec('Networks found', '<span class="chip">No typing needed</span>', '<p class="muted st-note">The networks the scanner finds are listed here once it has run. Read from the site with its first scan.</p>')}
      ${sec('Never touched', '<span class="chip">—</span>', `<p class="muted st-note">The site's never-touched list shows here with the first scan. Never touched wins: an address on this list is skipped even inside a network that is switched on.</p>`)}
      ${sec('Devices we never probe', '<span class="chip frag">— found</span>', '<p class="steel st-lead">Fragile devices are found but never probed. The scanner detects them itself; you can add more, never remove its own.</p><p class="muted st-note">Read from the site with its first scan. The scanner marks a device fragile itself, while it scans.</p>', 'grow')}
      <p class="muted st-note">No scan yet. The networks a scan finds, and the devices it must leave alone, show here after the first scan.</p><div class="ese-go">${button(lan)}</div></div>
    <div class="st-col"><p class="st-kick">Who approved it, and how it runs</p>
      ${sec('Authorisation', '', `${row('Approved by', '—')}${row('Window', '—')}${row('Scans run only', 'Only on a network approved or acknowledged before the scan runs, and only inside it')}${later}`)}
      ${sec('Scanning', '', `${lan ? '' : row('Simple scan', 'One click on safe defaults <span class="muted">· the button at the top of every page</span>')}${row('Scan speed', 'Automatic <span class="muted">· adapts to your network.</span>')}${row('Fragile devices', 'Left alone, on purpose')}`)}
      ${sec('SIEM connection', '<span class="chip">Optional add-on</span>', `${row('Status', '—')}<p class="muted st-note">Everything works without it. A SIEM only adds context; its logs never leave your network.</p>${later}`, 'grow')}</div>
    <div class="st-col"><p class="st-kick">What this console cannot see yet</p>
      <section class="panel st-sec st-nsy"><div class="panel-h"><h2>Logged-in scan</h2><span class="chip">Not set up</span></div><div class="panel-b">
        <p class="steel st-lead">Scans here look at devices from the network, without signing in. A logged-in scan reads installed software and patches from inside each device and finds much more.</p>
        <p class="muted st-note">Next: it needs a read-only login that you create for the scanner. Its password is never shown here.</p></div></section>
      <section class="panel st-sec st-nsy"><div class="panel-h"><h2>Cloud accounts</h2><span class="chip">Not connected</span></div><div class="panel-b">
        <p class="steel st-lead">No cloud account is connected, so this console checks nothing inside your cloud services.</p>
        <p class="muted st-note">Next: the outside scan comes first; reading a cloud account later needs a read-only login you create.</p></div></section>
      ${sec('Users and access', '', '<p class="muted st-lead">Choose who can scan and who can only view.</p>', 'grow')}</div>
  </div></div>`;
}

// Home before the first scan (SAFETY T08, pen 12:07): the Overview's own layout (round 5: a page keeps its layout when empty), every
// figure a dash, the one action the same button as every other empty page. Its CSS is pages/home.css, loaded the way the pages load
// theirs (a link made from import.meta.url), so no <link> sits in the markup.
function home(lan) {
  if (!document.querySelector('link[data-empty-css="home"]')) {
    const link = document.createElement('link');
    link.rel = 'stylesheet'; link.href = new URL('./pages/home.css', import.meta.url).href; link.dataset.emptyCss = 'home'; document.head.appendChild(link);
  }
  const row = (label, sub) => `<div class="hm-row"><div><b>${label}</b><small>${sub}</small></div><span class="hm-n hm-nc">—</span></div>`;
  return `<div class="page pg-home es-page" data-empty="home">
  <div class="hm-top"><div class="hm-head"><p class="hm-kicker">Home · before the first scan</p><h1 class="hm-h">No scan of this network yet.</h1>
    <p class="hm-lede">The first scan finds every device that answers, what it runs and what to fix first. Until then nothing is shown: no number is guessed.</p>
    <div class="hm-es-go">${button(lan)}</div></div>
    <aside class="hm-score" aria-label="The score: not measured yet"><div class="hm-score-h"><span>The score</span><span class="nsy">Not measured yet</span></div>
      <div class="hm-score-f"><p>A score for this network will show here, measured from what the scan finds and explained.</p><p class="quiet">It is not built yet, so no grade is shown or guessed.</p></div></aside></div>
  <div class="hm-cols">
    <section class="hm-col hm-fix"><h2>Fix first</h2><p class="quiet hm-from">after the first scan</p><p class="steel">The things to fix first, worst first, in plain words.</p></section>
    <section class="hm-col hm-numbers"><h2>The numbers</h2><p class="quiet hm-from">after the first scan</p>${row('Devices', 'every device that answers')}${row('Vulnerability matches', 'from what each device runs')}${row('Known-exploited', 'on the CISA KEV list')}${row('Not confirmed', LIKELY_WORDS)}</section>
    <section class="hm-col hm-net"><h2>The network</h2><p class="quiet hm-from">each from its latest finished scan</p><p class="steel">No finished scan of this network yet.</p></section>
  </div></div>`;
}

/** The page `route` shows before this site's first scan. */
export function emptyHTML(route, { lan }) {
  if (route === 'home') return home(lan);
  if (route === 'history') return history(lan);
  if (route === 'reports') return reports(lan);
  if (route === 'settings') return settings(lan);
  if (route === 'dashboard' || !PAGES[route]) return dashboard(lan);
  const [title, icon, headline, text] = PAGES[route];
  return `<div class="page es-page" data-empty="${route}">
  <div class="page-head"><div><h1>${title}</h1></div></div>
  <section class="panel es-one">${ring(icon)}<h2>${headline}</h2><p>${text}</p>${button(lan)}</section></div>`;
}
