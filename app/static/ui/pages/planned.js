// pages/planned.js: the ONE shared planned-feature page (T06, b3 nav-3-planned-siem; card.md "Suite nav" + "Planned tabs").
// Every planned tab in the nav opens it as #/planned/<key>; only the words change per tab. It shows no result and has no control:
// what the tab will do, what it needs, when (its phase), what works today without it, and the other tabs of its menu.
// The words below are b3/card.md's, as the pen checked them (the source item ids there never show on screen).
export const PLANNED = {
  'logged-in': { name: 'Logged-in scans', group: 'scan', phase: 1,
    does: 'Signs in to each device with a read-only account and reads its installed software and patch level, so a match is a fact, not a guess from a version banner. Windows first (Phase 1), then the rest of Linux (Phase 4).',
    needs: 'A read-only account your team creates for each kind of device (Windows, Linux), kept in a locked file outside the console; never shown, never logged.' },
  'active-directory': { name: 'Active Directory', group: 'scan', phase: 3,
    does: 'Shows attack paths in your Active Directory without changing anything: for example any user to domain admin in three steps, service accounts open to Kerberoasting, weak certificate templates.',
    needs: "A read-only domain account named in the engagement; the domain's lockout policy is read first; one account, no password guessing." },
  cloud: { name: 'Cloud', group: 'scan', phase: null,
    does: 'Reads the settings of your cloud accounts (AWS first, then Azure and Entra ID, Google Cloud, Microsoft 365) and lists the misconfigurations, as its own run beside the network scan.',
    needs: "A read-only role your team creates in each account, and the account IDs in the engagement's cloud scope (an allow list minus a deny list; deny wins).",
    when: 'Planned. The outside scan comes first; reading a cloud account later needs a read-only login you create.',
    today: 'No cloud account is connected, so this console checks nothing inside your cloud services.',
    show: [['The connected accounts', 'and their read-only role'], ['The misconfigurations', 'per account and service'], ['What is internet-exposed', 'in the cloud'], ['What the role could not read', '']] },
  'web-apps': { name: 'Web apps', group: 'scan', phase: 6,
    does: 'Tests your web applications while signed in, for the flaws a scan of the pages from outside cannot see.',
    needs: "A test login for each app and your approval for each run: its checks send attack payloads, so it runs behind the engagement's gates." },
  'ai-mcp': { name: 'AI & MCP services', group: 'results', phase: 1,
    does: 'Finds MCP servers and AI services (model and vector APIs) that answer on your network without sign-in, and names the kind of control that should cover each.',
    needs: 'Nothing new from you: read-only requests on the web ports the scan already found; fragile devices get none of it; names and versions only, never prompts or keys.' },
  patching: { name: 'Patching', group: 'fix', phase: null,
    does: 'Applies the fixes you approve, one change at a time, each with a way back.',
    needs: 'Our device agent or write access you grant, your approval for each change, and a rollback for each.' },
  hardening: { name: 'Hardening / CIS audits', group: 'fix', phase: 4,
    does: 'Checks Windows, Linux and database settings against CIS benchmarks and lists each setting that fails.',
    needs: 'The read-only logins of Logged-in scans. Network gear stays with configuration reads over TLS and SSH, no logins.' },
  proof: { name: 'Proof of exposure', group: 'prove', phase: null,
    does: 'Keeps the exact reply each device gave, so every finding carries its proof level (seen, shown, likely, confirmed) and anyone can re-check it later without touching your network.',
    needs: 'A decision on the draft proposal. "Confirmed" needs one approved safe check on the real device; the other levels come from the scan\'s own data.' },
  'attack-validation': { name: 'Attack validation', group: 'prove', phase: 5,
    does: 'Runs a small set of fixed, reviewed attack techniques on an approved device and shows, for each, whether it was blocked, detected or missed.',
    needs: 'Your approval for each action and a proof of clean-up afterwards; never on fragile devices.' },
  'detection-gap': { name: 'Detection gap', group: 'prove', phase: 1,
    does: 'Gives your security team the exact list of what each scan sent and when, per kind of probe, and shows which kinds they say raised an alert. It never says "no alerts" when nobody answered.',
    needs: "Your security team's answers per kind of probe, in the console or as a returned file. No SIEM access needed." },
  monitoring: { name: 'Monitoring', group: 'monitor', phase: 1,
    does: 'Repeats scans on a schedule inside the approved window and compares each with the last one.',
    needs: 'A schedule your team sets and an approved window; the first scheduled scan at a site needs your OK; fragile devices stay skipped.' },
  siem: { name: 'SIEM', group: 'monitor', phase: 4, sub: 'An optional add-on: every scan works without it.',
    does: 'Reads your monitoring system, read-only and inside your network, and fills the detection-gap table for you: which devices its agents watch, and whether it raised an alert while each kind of probe ran.',
    needs: 'A read-only user your team creates in the SIEM. Wazuh is the first one it reads; others (Splunk, Elastic, Microsoft Sentinel, QRadar) follow as clients ask for them.',
    when: 'Planned for Phase 4. The detection gap comes first, in Phase 1, and needs no SIEM: your security team answers per kind of probe.',
    today: 'Everything works without it. A SIEM only adds context; its logs never leave your network.',
    rows: [['SIEM', 'None · optional add-on'], ['Monitoring agent', 'Not checked (SIEM is optional)'], ['Every figure', 'From the scan itself; none waits for a SIEM']],
    show: [['The connection', 'which SIEM, its address, the read-only user, when it last answered'], ['Devices its agents watch', 'reporting, silent, or none'], ['Alerts per kind of probe', "in each scan's approved window"], ['What is shared with us', 'the counts per kind of probe, only if you opt in']] },
  alerts: { name: 'Alerts', group: 'monitor', phase: null,
    does: 'Sends one alert per change (a new device, a new open port, a new critical or high vulnerability, a certificate about to expire) to the people you choose.',
    needs: 'Monitoring switched on and a mail account; off until your site turns it on.' },
  compliance: { name: 'Compliance', group: 'report', phase: 4,
    does: "Maps this scan's findings and evidence to the frameworks you follow (SEBI CSCRF, CERT-In directions, DPDP, ISO 27001 Annex A).",
    needs: 'A compliance pack per framework.',
    today: "Not set up yet. A compliance pack maps this scan's findings to a framework you follow; none is mapped today, so this report makes no compliance claim." },
  engagements: { name: 'Engagements & authorisation', group: 'platform', phase: 3,
    does: "Holds each engagement's rules that the scanner enforces: which techniques may run, when, on which hosts and identities, and the limits on each action.",
    needs: 'The rules set per engagement as run settings; the signed contract stays with your contract team.' },
  integrations: { name: 'Integrations', group: 'platform', phase: 4,
    does: 'Sends findings to your ticketing system (Jira, ServiceNow), a webhook or chat, or a CSV/JSON export with stable IDs.',
    needs: 'Your OK, per engagement, to send findings to another system; redacted by default.' },
  sensors: { name: 'Sensors & agents', group: 'platform', phase: '3-6',
    does: 'Lists the scanners and agents that report to this console: the downloadable agent, our scanner VM, the endpoint agent and, later, a hardware sensor.',
    needs: 'An agent at each site; it connects out to the console only.' },
  users: { name: 'Users & access', group: 'platform', phase: 6,
    does: 'Accounts and roles for each person who uses the console, with single sign-on.',
    needs: "The central console (one console for many clients, each client's data kept apart)." },
};

const tagText = (phase) => `Planned${phase == null ? '' : ` · Phase${String(phase).includes('-') ? 's' : ''} ${phase}`}`;
export const tagHTML = (phase) => `<span class="nv-s plan">${tagText(phase)}</span>`;
const whenText = (t) => t.when || (t.phase == null ? 'Planned; it is not on a phase of the roadmap yet.'
  : String(t.phase).includes('-') ? `Planned for Phases ${String(t.phase).replace('-', ' to ')}.` : `Planned for Phase ${t.phase}.`);
const inPhase = (phase, n) => { if (phase == null) return false; const [a, b = a] = String(phase).split('-').map(Number); return n >= a && n <= b; };

export function mount(host, feed, ctx) {
  const { esc } = ctx.ui;
  const link = document.createElement('link');
  link.rel = 'stylesheet'; link.href = new URL('./planned.css', import.meta.url).href; document.head.appendChild(link);
  const key = (location.hash.replace(/^#\/?/, '').split('/')[1] || '');
  const t = Object.hasOwn(PLANNED, key) ? PLANNED[key] : null;
  if (!t) {
    host.innerHTML = `<div class="page pg-planned"><div class="page-head"><div><h1>Not in the menu</h1><p>This address names no tab. <a href="#/home">Back to the Overview</a></p></div></div></div>`;
    return { destroy() { link.remove(); } };
  }
  const blk = (k, v) => `<div class="pl-row"><span class="pl-k">${k}</span><span class="pl-v">${esc(v)}</span></div>`;
  const group = ctx.navGroup ? ctx.navGroup(t.group) : null;
  const sib = group ? group.tabs.filter((x) => x.label !== t.name) : [];
  const show = t.show ? `<section class="panel pl-show"><div class="pl-h"><h2>What this tab will show</h2><span class="quiet">drawn here once it is built</span></div>
      ${t.show.map(([h, s], i) => `<div class="pl-place"><div><b>${esc(h)}</b>${s ? `<small>${esc(s)}</small>` : ''}</div><div class="pl-dash" aria-hidden="true"><i style="width:${[86, 64, 92, 70][i % 4]}%"></i><i style="width:${[48, 72, 40, 58][i % 4]}%"></i></div></div>`).join('')}
      <p class="quiet">Dashed lines hold the places; nothing on this page is a result.</p></section>` : '';
  const today = `<section class="panel"><h2>Works without it</h2><p>${esc(t.today || 'Every scan works without it: the figures on the other tabs come from the scan itself.')}</p>
      ${(t.rows || []).map(([k, v]) => `<div class="pl-kv"><span>${esc(k)}</span><span>${esc(v)}</span></div>`).join('')}</section>`;
  const plan = `<section class="panel"><h2>Where it sits in the plan</h2>
      <div class="pl-rail" aria-hidden="true">${[0, 1, 2, 3, 4, 5, 6].map((n) => `<span class="${n === 0 ? 'now' : inPhase(t.phase, n) ? 'at' : ''}"></span>`).join('')}</div>
      <div class="pl-rail pl-nums" aria-hidden="true">${[0, 1, 2, 3, 4, 5, 6].map((n) => `<b class="${n === 0 || inPhase(t.phase, n) ? 'on' : ''}">${n === 0 ? 'now' : n}</b>`).join('')}</div>
      <p>${esc(whenText({ phase: t.phase }))} Phases follow the roadmap and can move; this tab says so when it does.</p>
      <p class="quiet">The tab stays in the menu with its tag until it works, so the whole suite is always in view.</p></section>`;
  const also = group ? `<section class="panel"><h2>Also in ${esc(group.label)}</h2>
      ${sib.map((x) => `<a class="pl-sib" href="${esc(x.href)}"><span>${esc(x.label)}</span>${x.tag}</a>`).join('')}</section>` : '';
  host.innerHTML = `<div class="page pg-planned" data-testid="planned">
    <div class="pl-head"><h1>${esc(t.name)}</h1><span class="pl-chip">${tagText(t.phase)}</span>${t.sub ? `<span class="pl-sub">${esc(t.sub)}</span>` : ''}</div>
    <div class="pl-cols"><div class="pl-col"><section class="panel"><h2>Not set up yet</h2>${blk('What it will do', t.does)}${blk('What it needs', t.needs)}${blk('When', whenText(t))}</section>${show}</div>
      <div class="pl-col">${today}${plan}${also}</div></div></div>`;
  return { destroy() { link.remove(); } };
}
