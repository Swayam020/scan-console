// scan/advanced.js: the Advanced scan form inside the new console, at #/scan/advanced (T03; pen rulings 27 Nov 11:03).
// Loopback only: it sits in the analyst bundle, and only scan/page.js (which frame.js loads behind !LAN) imports it.
// It holds no word, default or check of its own. It asks the classic form's page (GET /scans/new) and shows that answer's
// own <main>, copied node by node through the lists below; anything outside them shows none of the form, only one line
// and a link to the classic page (fail closed). A start posts the form's own fields (its token too) to POST /scans, the
// path the classic page takes, so the server checks everything again exactly as it does there. Never sent twice.
import { getPage, postPage } from '/static/ui/net.js';

// What may be copied: every tag and attribute new_scan.html emits, and nothing that runs, loads or hides
// (tests/test_ui_advanced.py renders the template in every state it has and checks it against these lists).
const TAGS = ['A', 'BUTTON', 'CODE', 'DIV', 'FORM', 'H1', 'H2', 'INPUT', 'LABEL', 'LI', 'OPTION', 'P', 'SECTION', 'SELECT', 'SPAN', 'STRONG', 'UL'];
const ATTRS = { action: ['FORM'], autocomplete: ['INPUT'], checked: ['INPUT'], class: TAGS, disabled: ['INPUT', 'SELECT'], for: ['LABEL'], href: ['A'], id: TAGS, method: ['FORM'], name: ['INPUT', 'SELECT'], role: TAGS, selected: ['OPTION'], type: ['INPUT', 'BUTTON'], value: ['INPUT', 'OPTION'] };
const IDS = ['engagement', 'range', 'hosts', 'profile'];       // the form's own ids: no console file uses them (pen rule 10)
const NAMES = ['token', 'site', 'engagement', 'range', 'hosts', 'profile', 'stages', 'baseline', 'analyst', 'full_web', 'allow_gaps'];
const TYPES = { INPUT: ['', 'hidden', 'checkbox'], BUTTON: ['submit'] };
const FORMS = { '/scans/new': 'get', '/scans': 'post' };    // the two forms, each with its one method (pen rule 3)
// the server's own rules for a site name and a run id (scanengine/site.py NAME_RE, scanengine/run.py RUN_ID_RE and RUN_ID_MAX)
const NAME = /^[a-z0-9][a-z0-9-]{0,40}$/;
const RUN_ID = /^\d{8}_\d{6}(-\d+)?$/;

const urlOf = (s) => { try { return new URL(s, location.origin); } catch { return null; } };
const liveRun = (st) => `/ui?site=${encodeURIComponent(st.site)}&run=${encodeURIComponent(st.run_id)}#/dashboard`;
const liveOf = (site) => (NAME.test(site) ? `/ui?site=${encodeURIComponent(site)}#/dashboard` : '/ui#/dashboard');

// A run's own path, /runs/<site>/<run id>, and nothing else: no query, no hash, both parts by the server's rules.
function runOf(u) {
  const parts = u ? u.pathname.split('/') : [];
  if (!u || u.origin !== location.origin || u.search || u.hash || parts.length !== 4 || parts[0] !== '' || parts[1] !== 'runs') return null;
  const site = parts[2], runId = parts[3];
  return NAME.test(site) && RUN_ID.test(runId) && runId.length <= 128 ? { site, run_id: runId } : null;
}

// A link the copy keeps as a link: the classic form's page with only a site and a profile (a reload of this form), or a
// run's path (opened on Live, pen Q2). Any other href is null, and its link shows as plain text.
function linkOf(href) {
  const u = href === null ? null : urlOf(href);
  if (!u) return null;
  if (u.origin !== location.origin || u.hash) return null;
  if (u.pathname === '/scans/new') {
    const keys = Array.from(u.searchParams.keys());
    if (new Set(keys).size !== keys.length || !keys.every((k) => k === 'site' || k === 'profile')) return null;
    const form = { site: u.searchParams.get('site') ?? '', profile: u.searchParams.get('profile') ?? '' };
    return { href: u.pathname + u.search, form };
  }
  const run = runOf(u);
  return run ? { href: liveRun(run), run } : null;
}

// A fresh copy of one parsed node, or null when anything in it is off the lists (then none of the answer is shown).
// Text is copied as text; every element is built new with only its allowed attributes.
function copyOf(node, kept) {
  if (node.nodeType === Node.TEXT_NODE) return document.createTextNode(node.nodeValue);
  if (node.nodeType !== Node.ELEMENT_NODE || node.namespaceURI !== 'http://www.w3.org/1999/xhtml') return null;
  const tag = node.tagName;
  if (!TAGS.includes(tag)) return null;
  if (Object.hasOwn(TYPES, tag) && !TYPES[tag].includes(node.getAttribute('type') ?? '')) return null;
  const action = node.getAttribute('action') ?? '', method = (node.getAttribute('method') ?? '').toLowerCase();
  if (tag === 'FORM' && (!Object.hasOwn(FORMS, action) || FORMS[action] !== method)) return null;
  const link = tag === 'A' ? linkOf(node.getAttribute('href')) : null;
  const el = document.createElement(tag === 'A' && !link ? 'span' : tag);
  for (const a of Array.from(node.attributes)) {
    if (!Object.hasOwn(ATTRS, a.name) || !ATTRS[a.name].includes(tag)) return null;
    if ((a.name === 'id' || a.name === 'for') && !IDS.includes(a.value)) return null;
    if (a.name === 'name' && !NAMES.includes(a.value)) return null;
    if (a.name === 'href') { if (link) el.setAttribute('href', link.href); continue; }
    el.setAttribute(a.name, a.value);
  }
  for (const child of Array.from(node.childNodes)) {
    const c = copyOf(child, kept);
    if (!c) return null;
    el.append(c);
  }
  if (link) kept.set(el, link);
  return el;
}

// One plain line: each part a string, or [href, words] for a link.
function line(...parts) {
  const p = document.createElement('p');
  for (const part of parts) {
    if (typeof part === 'string') { p.append(part); continue; }
    const a = document.createElement('a');
    a.setAttribute('href', part[0]);
    a.textContent = part[1];
    p.append(a);
  }
  return p;
}

function openRun(st) {
  location.assign('/ui?site=' + encodeURIComponent(st.site) + '&run=' + encodeURIComponent(st.run_id) + '#/dashboard');
}

export function mountAdvanced(host) {
  let gone = false, busy = false, links = new WeakMap();
  const note = document.createElement('div'), box = document.createElement('div'), page = document.createElement('div');
  note.className = 'adv-note'; box.className = 'adv-form'; page.className = 'page adv-page';   // B1: the carbon skin (scan/style.css)
  page.append(note, box);
  host.replaceChildren(page);

  const show = (...parts) => { note.replaceChildren(); box.replaceChildren(line(...parts)); };
  const cannot = () => show('This form cannot be shown here: ', ['/scans/new', 'open the classic form'], '.');

  // The answer's one <main>, copied whole, and only when it holds the site form (the new-scan page, pen rule 2).
  function showForm(r) {
    if (!r.type.startsWith('text/html')) return false;
    const doc = new DOMParser().parseFromString(r.html, 'text/html');
    const mains = doc.querySelectorAll('main');
    if (mains.length !== 1) return false;
    const kept = new WeakMap(), copy = document.createDocumentFragment();
    for (const child of Array.from(mains[0].childNodes)) {
      const c = copyOf(child, kept);
      if (!c) return false;
      copy.append(c);
    }
    if (copy.querySelectorAll('form[action="/scans/new"]').length !== 1) return false;
    links = kept;
    box.replaceChildren(copy);
    return true;
  }
  const shownOk = (r) => { try { return showForm(r); } catch { return false; } };

  // The form for a site and a profile ('' for none), as GET /scans/new answers it.
  async function load(q) {
    if (busy || gone) return;
    if (q.site !== '' && !NAME.test(q.site)) { cannot(); return; }
    busy = true;
    for (const b of box.querySelectorAll('button')) b.disabled = true;
    note.replaceChildren(line('Loading the form: the first load checks the scan tools, which can take up to 30 seconds.'));
    const r = await getPage(`/scans/new?site=${encodeURIComponent(q.site)}&profile=${encodeURIComponent(q.profile)}`);
    if (gone) return;
    busy = false;
    note.replaceChildren();
    if (!r || r.redirected || r.status !== 200 || !shownOk(r)) cannot();
  }

  // One click, one POST: the form's own fields as the browser would send them. Only a followed 303 to a run's path is a
  // start; a refusal shows the server's own form again; no answer, or any other, is said and never sent again.
  async function start(form) {
    if (busy || gone) return;
    const site = String(new FormData(form).get('site') ?? '');
    const body = new URLSearchParams(new FormData(form));
    busy = true;
    for (const b of box.querySelectorAll('button')) b.disabled = true;
    note.replaceChildren(line('Sent: the console checks it all again before it starts.'));
    const r = await postPage('/scans', body);
    if (gone) return;
    note.replaceChildren();
    if (r === 'slow' || r === false) { show('The console did not answer: the scan may have started. ', [liveOf(site), 'Open Live'], ' to check; this page does not send it again.'); return; }
    const run = r.redirected ? runOf(urlOf(r.url)) : null;
    if (run) { openRun(run); return; }
    if (!r.redirected && r.status >= 400 && r.status < 500 && shownOk(r)) { busy = false; return; }   // N5: a 4xx refusal only; a 5xx is not a start
    // NEXT 152 NIT-2: a 5xx says so; the buttons stay disabled as before. Review 122197a9 SHOULD-1: not "could not start": a 5xx
    // can come with an engine launched (a stuck child after START_FAILED, an uncaught error after the launch), so Live decides
    if (!r.redirected && r.status >= 500) { show('The console answered with an error: the scan may not have started. ', [liveOf(site), 'Open Live'], ' to check; this page does not send it again.'); return; }
    show('The answer was not a start; ', [liveOf(site), 'open Live'], ' to check.');
  }

  box.addEventListener('submit', (e) => {
    e.preventDefault();
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const action = form.getAttribute('action');
    if (action === '/scans/new') load({ site: String(new FormData(form).get('site') ?? ''), profile: '' });
    else if (action === '/scans') start(form);
  });
  box.addEventListener('click', (e) => {
    const a = e.target instanceof Element ? e.target.closest('a') : null;
    const link = a ? links.get(a) : undefined;
    if (!link) return;
    e.preventDefault();
    if (link.run) openRun(link.run); else load(link.form);
  });

  load({ site: '', profile: '' });
  return { destroy() { gone = true; } };
}
