// empty.js: what every page shows before this site's first scan (P2b item 6; Swayam picked option C, UI-FINAL-ONE-26N).
// The dashboard is the signal flow picture in its empty form: the stats strip along the top, every bank and shelf with no
// device, and the gate in the middle as the one action, "Scan this network". Every other page gets the same ring and words
// for its own subject. No number is shown: nothing has been scanned yet. On LAN (the client view) there is no button: the
// security team starts scans from its own console. The button is a [data-scan-now] the frame wires to its Scan button.
import { svgIcon } from './icons.js';

const BANKS = [['endpoint', 'Endpoints'], ['server', 'Servers'], ['network', 'Network devices'], ['iot', 'Printers, cameras'],
  ['internet', 'Internet-facing'], ['unknown', 'Not identified']];
const SHELVES = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['clean', 'Nothing found'],
  ['dark', 'Left alone on purpose']];
const STRIP = [['devices found', 'after the first scan'], ['vulnerability matches', 'after the first scan'],
  ['known-exploited matches', 'on the CISA KEV list'], ['matches not confirmed', 'from the version a service shows']];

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
      <div class="hm-q" aria-hidden="true">?</div>
      <div class="hm-score-f"><p>No grade is shown until the engine measures the score and explains it.</p></div></aside></div>
  <div class="hm-cols">
    <section class="hm-col hm-fix"><h2>Fix first</h2><p class="quiet hm-from">after the first scan</p><p class="steel">The things to fix first, worst first, in plain words.</p></section>
    <section class="hm-col hm-numbers"><h2>The numbers</h2><p class="quiet hm-from">after the first scan</p>${row('Devices', 'every device that answers')}${row('Vulnerability matches', 'from what each device runs')}${row('Known-exploited', 'on the CISA KEV list')}${row('Not confirmed', 'from the version a service shows')}</section>
    <section class="hm-col hm-net"><h2>The network</h2><p class="quiet hm-from">each from its latest finished scan</p><p class="steel">No finished scan of this network yet.</p></section>
  </div></div>`;
}

/** The page `route` shows before this site's first scan. */
export function emptyHTML(route, { lan }) {
  if (route === 'home') return home(lan);
  if (route === 'dashboard' || !PAGES[route]) return dashboard(lan);
  const [title, icon, headline, text] = PAGES[route];
  return `<div class="page es-page" data-empty="${route}">
  <div class="page-head"><div><h1>${title}</h1></div></div>
  <section class="panel es-one">${ring(icon)}<h2>${headline}</h2><p>${text}</p>${button(lan)}</section></div>`;
}
