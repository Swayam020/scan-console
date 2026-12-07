// feed.js: the ONE way the UI gets scan data (P1). It folds one finished run's snapshot, the JSON of
// GET /api/runs/{site}/{run_id}/feed, into the state every page reads. It never plays: `start()`
// folds every event, sets the clock to the end and emits `reset` once.
//
//   const feed = createFeed({ snapshot });
//   feed.on('reset', (e, state) => …);   // subscribe first …
//   feed.start();                         // … then start
//
// The snapshot has two shapes (snapshot.shape): `analyst` on the loopback console, `lan` on the
// read-only client console. The LAN shape has no stages, tool names, logs, files or audit lines;
// there the progress reads "step k of n" from run.steps.
//
// Events (every handler gets (event, state)):
//   reset    the state was rebuilt. Re-draw everything from `state`.
//   run, stage (analyst only), sweep, device, update, vuln, finding, diff, audit (analyst only)
//   '*'      every event above
// state.totals is the snapshot's totals (P0's one count): the UI never counts vuln rows for a total.
// state.coverage is the snapshot's per-area words: { word, reason } (the analyst-only `state` key is read in two places only: model.uncheckedWhy, which on LAN matches the failed sentence of feedview.PLAIN_REASON instead, and Live's step strip, main.js stepStrip, which LAN never shows).

import { SEVERITIES, STAGE_WORDS, SERVICES, AREA_WORDS as AREA_LABELS, tierOf, productText } from './catalog.js';
export const FILE_WHY = "This step's results could not be read.";   // feedview.PLAIN_REASON['missing'] and ['unreadable'], word for word

export { SEVERITIES };
export const SEVERITY_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
/** A finding's severity as the state keeps it: one of SEVERITIES, else 'unknown' ("No score"), so no raw value reaches a page (XSS audit F1). */
export const severityKey = (s) => (SEVERITIES.includes(s) ? s : 'unknown');
export const severityRank = (s) => { const i = SEVERITIES.indexOf(s); return i < 0 ? 99 : i; };
export const worstSeverity = (list) => list.slice().sort((a, b) => severityRank(a) - severityRank(b))[0] || null;

// NEXT 496: why a role is 'unknown', the engine's fixed words (scanengine/roles.py), in the order they are tried.
// The server sends `unknown_why` already computed for the record it sends; this mirror also covers a record that
// carries no such key (an older snapshot, a hand-built test): same fixed words, same order, no raw text.
// NEXT 496 r1: "no open ports" only when this run's ports stage really ran (portsChecked below);
// the locally administered bit is not proof of privacy (QEMU/Docker/VirtualBox use it too).
export const UNKNOWN_WHY = ['no open ports', 'locally assigned MAC (privacy or virtual)',
  'locally assigned MAC (virtual)', 'fragile: not probed', 'services seen, no matching rule'];
const PRIVATE_VENDOR = 'Private MAC (randomized)';
const VIRTUAL_PREFIX = ['525400', '0242', '0a0027'];
const macHex = (m) => String(m).replace(/[:.-]/g, '').toLowerCase();
const macHexes = (rec) => (Array.isArray(rec.macs) ? rec.macs.filter((m) => typeof m === 'string' && /^[0-9a-f]{12}$/.test(macHex(m))).map(macHex) : []);
const isPrivateMac = (m) => /^[0-9a-f]{12}$/.test(macHex(m)) && (parseInt(macHex(m)[1], 16) & 2) !== 0;
const isVirtualMac = (m) => isPrivateMac(m) && VIRTUAL_PREFIX.some((p) => macHex(m).startsWith(p));
/** This run's own ports stage listed ports: model.js portsChecked, in the feed's words (coverage.ports.word). */
export const portsWereChecked = (snap) => ['checked', 'partly checked'].includes(snap?.coverage?.ports?.word);
export function unknownWhyOf(rec, portsChecked = false) {
  if (!rec || (typeof rec.role === 'string' && rec.role && rec.role !== 'unknown')) return null;
  const ports = Array.isArray(rec.ports) ? rec.ports.filter((p) => p && Number.isInteger(p.port)) : [];
  if (!ports.length) {
    if (portsChecked && rec.fragile !== true) return UNKNOWN_WHY[0];
    // fail closed: an unproven empty port list gets no reason (an import, a failed/stopped/
    // interrupted/skipped ports stage), except the fragile flag, which proves "not probed"
    const macs0 = macHexes(rec);
    if (rec.vendor === PRIVATE_VENDOR || macs0.some(isPrivateMac)) {
      return macs0.some(isVirtualMac) ? UNKNOWN_WHY[2] : UNKNOWN_WHY[1];
    }
    return rec.fragile === true ? UNKNOWN_WHY[3] : null;
  }
  const macs = macHexes(rec);
  if (rec.vendor === PRIVATE_VENDOR || macs.some(isPrivateMac)) return macs.some(isVirtualMac) ? UNKNOWN_WHY[2] : UNKNOWN_WHY[1];
  if (rec.fragile === true) return UNKNOWN_WHY[3];
  return UNKNOWN_WHY[4];
}
const knownWhy = (w) => (typeof w === 'string' && UNKNOWN_WHY.includes(w) ? w : null);
const hasOwnWhy = (rec) => Object.prototype.hasOwnProperty.call(rec, 'unknown_why');
/** NEXT 495c (§9.1): the listener's hint as the feed shows it, {class, rule} only, or null. The server sends it already
 *  validated (feedview._seen_fact, a closed class word and a rule id); this keeps that shape on a hand-built record. */
export function seenOf(rec) {
  const s = rec && rec.seen;
  return s && typeof s === 'object' && !Array.isArray(s) && typeof s.class === 'string' && typeof s.rule === 'string'
    ? { class: s.class, rule: s.rule } : null;
}

// Asset classes: a grouping the UI derives from the engine's roles (the engine has no such field).
export const ASSET_CLASSES = [
  { id: 'endpoint', label: 'Endpoints', one: 'Endpoint', says: 'Laptops and desktops' },
  { id: 'server', label: 'Servers', one: 'Server', says: 'Servers, domain controllers and storage' },
  // NEXT 497: a build number shared by a client and a Server SKU ("Windows 10 / Server 2019 Build 17763") is neither
  // knowable: the neutral word, its own class so Live's groups and counts stay honest too
  { id: 'windows', label: 'Windows', one: 'Windows', says: 'Windows PCs and servers on a build shared by both' },
  { id: 'network', label: 'Network devices', one: 'Network device', says: 'Firewalls, switches and access points' },
  { id: 'iot', label: 'Printers and cameras', one: 'Printer or camera', says: 'Printers, cameras and recorders' },
  { id: 'internet', label: 'Internet-facing', one: 'Internet-facing service', says: 'Services on the public addresses you approved, as the inside scan saw them' },
  { id: 'unknown', label: 'Not identified yet', one: 'Device not identified yet', says: 'Found, but the scan could not tell what it is' },
];
const NETWORK_ROLES = ['firewall', 'switch', 'access-point', 'router', 'network-device'];
const SERVER_ROLES = ['domain-controller', 'pam-vault', 'jump-server', 'linux', 'nas', 'website', 'mail-gateway', 'vpn-gateway',
  'esxi-host'];
const ENDPOINT_ROLES = ['apple-mobile', 'apple-computer'];   // NEXT 332, 344: a confirmed iPhone/iPad or Mac (likely_roles.ENDPOINT_ROLES, the twin)
export const ROLE_LABEL = {
  firewall: 'Firewall', switch: 'Network switch', 'access-point': 'Wi-Fi access point', 'network-device': 'Network equipment', 'domain-controller': 'Domain controller',
  'pam-vault': 'Privileged-access vault', 'jump-server': 'Jump server', windows: 'Windows computer', linux: 'Linux server', nas: 'Network storage',
  printer: 'Printer', camera: 'Camera or video recorder', website: 'Public website', 'mail-gateway': 'Mail gateway', 'vpn-gateway': 'VPN gateway',
  'apple-mobile': 'Apple iPhone or iPad', 'esxi-host': 'VMware ESXi host', 'apple-computer': 'Apple computer (Mac)',
  unknown: 'Not identified yet',
};
// a role as the console says it: its label, else a site role's id said as words, "(site role)" where those words are a label's
// already; any other text unchanged. The twin of scanengine/report_main.role_word + earlier_roles.label_of (DECIDE-NIGHT-30N 20)
const ROLE_ID = /^[a-z0-9][a-z0-9_-]*$/;
const LABELS = new Set(Object.values(ROLE_LABEL));
export function roleWords(role) {
  if (typeof role !== 'string' || !ROLE_ID.test(role)) return role;
  if (Object.hasOwn(ROLE_LABEL, role)) return ROLE_LABEL[role];
  const w = role.replace(/[-_]+/g, ' ').trim();             // NEXT 319-H: a run of - or _ is one space (the twin splits on runs)
  const words = w.charAt(0).toUpperCase() + w.slice(1).toLowerCase();
  return LABELS.has(words) ? `${words} (site role)` : words;
}
export const AGENT_LABEL = {
  active: 'Monitoring agent active', disconnected: 'Monitoring agent not reporting', never_connected: 'Monitoring agent never connected',
  pending: 'Monitoring agent pending', absent: 'No monitoring agent', 'not-checked': 'Monitoring coverage not checked',
  unknown: 'Monitoring agent status unknown',
};
export const END_WORDS = {
  done: 'Scan complete', partial: 'Scan complete — one or more checks did not finish', stopped: 'Scan stopped',
  interrupted: 'Scan was interrupted', failed: 'Scan failed', imported: 'Imported scan', unreadable: 'This scan could not be read',
};
/** CVE id -> the row's own `title` (the knowledge base's description), filled from the vuln rows. */
export const cveTitles = new Map();
export const cveFacts = new Map();   // ui-plain: the KB's public NVD facts by CVE id (feedview kb_facts: a CVSS 3.x vector, a first fixed version)
export const FINISHED = ['done', 'partial', 'stopped', 'interrupted', 'failed', 'imported'];
const WORD_RAN = ['checked', 'partly checked', 'recorded by an import'];

// SAFETY UI polish #16 (28 Nov): a free run's authorisation as the feed sends it, only in its exact shape (a string sentence and a
// whole number of hours); anything else is null, which Settings reads as "Not read" (fail closed)
const authOf = (snap) => { const a = snap.authorisation; return a && typeof a === 'object' && typeof a.sentence === 'string' && a.sentence
  && Number.isInteger(a.free_run_hours) && a.free_run_hours > 0 && typeof a.cidr === 'string' && a.cidr && typeof a.acknowledged === 'string' && a.acknowledged
  ? { sentence: a.sentence, free_run_hours: a.free_run_hours, free_run_hours_recorded: a.free_run_hours_recorded === true, cidr: a.cidr, acknowledged: a.acknowledged } : null; };   // NEXT 236: only an exact true is the run's own limit

// NEXT 467: the run's target-name panel data (the old run page's Targets block, ported to /ui). The analyst snapshot
// carries `targets` / `targets_refused`; the LAN shape carries neither, and these read nothing on it. Rows are
// shape-checked as feedview shapes them: a torn record drops that row, never a half row; a name is text, never markup.
// `targets_refused` is three-state: an array as feedview shaped it, [] when the snapshot has no such key (an older
// server), and null when the list could not be read (feedview's null, anything else that is not an array, or an array
// with records but not one readable) — the panel says so, never "every name resolved" (safety r0 n1).
const wordOf = (v) => (typeof v === 'string' ? v : '');
const targetsOf = (xs) => (Array.isArray(xs) ? xs : []).flatMap((t) => (!t || typeof t !== 'object' || !wordOf(t.name) ? []
  : [{ name: t.name, addresses: (Array.isArray(t.addresses) ? t.addresses : []).filter((a) => typeof a === 'string'),
    resolved: wordOf(t.resolved), resolved_exact: wordOf(t.resolved_exact), matched: wordOf(t.matched),
    refused: (Array.isArray(t.refused) ? t.refused : []).flatMap((r) => (r && typeof r === 'object' &&
      typeof r.address === 'string' && r.address ? [{ address: r.address, reason: wordOf(r.reason) }] : [])) }]));
const refusedTargetsOf = (xs) => {
  if (xs === undefined) return [];                 // an older server sends no key: nothing to claim
  if (!Array.isArray(xs)) return null;             // present and unreadable: the panel says so (n1)
  const rows = xs.flatMap((r) => (r && typeof r === 'object' && wordOf(r.name)
    ? [{ name: r.name, reason: wordOf(r.reason) }] : []));
  return xs.length && !rows.length ? null : rows;  // records, none readable: unreadable, never "none refused"
};

function classOf(rec, service) {
  if (service === 'external') return 'internet';
  const role = rec.role || 'unknown';
  if (NETWORK_ROLES.includes(role)) return 'network';
  if (SERVER_ROLES.includes(role)) return 'server';
  // NEXT 497: a client name AND "Server" in the OS text is a build shared by both SKUs: neither word is knowable, so
  // the neutral class. Only one of the two names keeps the old words (client -> endpoint, Server -> server).
  if (role === 'windows') {
    const os = `${rec.smb?.os || ''} ${rec.wazuh?.os || ''}`;
    return /server/i.test(os) ? (/Windows (7|8|8\.1|10|11)\b/i.test(os) ? 'windows' : 'server') : 'endpoint';
  }
  if (role === 'printer' || role === 'camera') return 'iot';
  if (ENDPOINT_ROLES.includes(role)) return 'endpoint';
  return 'unknown';
}
// NEXT 397: twin of scanengine/devname.best_name: a name that is only a service word of the device's own ports ("jgroups") is no name
const serviceWords = (rec) => new Set((Array.isArray(rec.ports) ? rec.ports : []).map((p) => (typeof p?.service === 'string' ? p.service.trim().replace(/\?+$/, '').toLowerCase() : '')).filter(Boolean));
// NEXT 505: twin of scanengine/devname.py: a certificate CN is a device name only when it looks like a host name and is not
// a known product/service string ("AnyDesk Client", "JGroups", "Wazuh Manager"). Keep PRODUCT_NAMES and looksLikeHostName
// in step with the Python twins; tests/test_next505_cert_cn_names.py pins them.
const PRODUCT_NAMES = [
  'AnyDesk', 'AnyDesk Client', 'TeamViewer', 'RustDesk', 'RealVNC', 'TightVNC', 'UltraVNC', 'VNC Server',
  'Chrome Remote Desktop', 'Splashtop', 'LogMeIn', 'GoToMyPC', 'ScreenConnect', 'ConnectWise', 'Dameware', 'Radmin',
  'Remote Desktop', 'BeyondTrust', 'CyberArk', 'Thycotic', 'Delinea', 'Wazuh', 'Wazuh Manager', 'Wazuh Agent',
  'Wazuh Dashboard', 'Wazuh Indexer', 'Wazuh Server', 'Wazuh API', 'Wazuh Cluster', 'Wazuh REG', 'Elastic Agent',
  'Elastic Fleet', 'Elastic Fleet Server', 'Elasticsearch', 'Kibana', 'Logstash', 'Beats', 'Splunk',
  'Splunk Forwarder', 'Splunk Universal Forwarder', 'Grafana', 'Grafana Loki', 'Prometheus', 'Alertmanager',
  'OpenTelemetry Collector', 'Fluentd', 'Fluent Bit', 'Apache', 'Apache httpd', 'Apache HTTP Server',
  'Apache Tomcat', 'Tomcat', 'Apache Coyote', 'nginx', 'Microsoft-IIS', 'IIS', 'lighttpd', 'Jetty', 'JBoss',
  'WildFly', 'WebLogic', 'WebSphere', 'GlassFish', 'Node.js', 'Express', 'OpenSSL', 'HAProxy', 'Envoy', 'Traefik',
  'Caddy', 'Gunicorn', 'uWSGI', 'Phusion Passenger', 'Cherokee', 'JGroups', 'OpenSSH', 'Dropbear', 'vsftpd',
  'ProFTPD', 'Pure-FTPd', 'FileZilla Server', 'Postfix', 'Dovecot', 'Exim', 'Sendmail', 'BIND', 'dnsmasq', 'Unbound',
  'PowerDNS', 'Squid', 'Varnish', 'WinGate', 'Kerio', 'JGroups Cluster', 'MySQL', 'MariaDB', 'PostgreSQL',
  'Microsoft SQL Server', 'SQL Server', 'Oracle Database', 'Redis', 'MongoDB', 'Memcached', 'CouchDB', 'Cassandra',
  'ScyllaDB', 'Neo4j', 'RabbitMQ', 'Apache Kafka', 'Kafka', 'Apache ZooKeeper', 'ZooKeeper', 'VMware', 'VMware ESXi',
  'VMware vCenter', 'vCenter Server', 'ESXi', 'Proxmox', 'Proxmox Virtual Environment', 'Hyper-V',
  'Microsoft Hyper-V', 'XenServer', 'Citrix Hypervisor', 'Nutanix', 'Nutanix Prism', 'QEMU', 'KVM', 'VirtualBox',
  'Docker', 'Docker Engine', 'containerd', 'Kubernetes', 'Kubernetes API', 'etcd', 'HashiCorp Nomad', 'Portainer',
  'Tenable Nessus', 'Nessus', 'Cloudera Manager', 'Streamlit', 'Milvus', 'Ray', 'FortiGate', 'Fortinet', 'Sophos',
  'Sophos Firewall', 'SonicWall', 'pfSense', 'OPNsense', 'MikroTik', 'RouterOS', 'UniFi', 'UniFi Network',
  'Ubiquiti', 'EdgeOS', 'EdgeRouter', 'Cisco', 'Cisco IOS', 'Juniper', 'Junos', 'Palo Alto', 'GlobalProtect',
  'Check Point', 'WatchGuard', 'DrayTek', 'Zyxel', 'TP-Link', 'Netgear', 'Aruba', 'Ruckus', 'Hikvision', 'Dahua',
  'Axis', 'Axis Communications', 'Avigilon', 'Hanwha', 'Uniview', 'Vivotek', 'Mobotix', 'CP Plus', 'HP LaserJet',
  'HP OfficeJet', 'HP DeskJet', 'HPE', 'Hewlett Packard Enterprise', 'Brother', 'Canon', 'Kyocera', 'Ricoh', 'Xerox',
  'Konica Minolta', 'Lexmark', 'Epson', 'Sharp', 'Zebra', 'Pantum', 'OKI', 'Fujifilm',
];
const productKey = (value) => String(value).toLowerCase().replace(/[^a-z0-9]+/g, '');
const PRODUCT_KEYS = new Set(PRODUCT_NAMES.map(productKey));
const PRODUCT_VERSION = /^(.*?)[\s/_]+v?[0-9]+(?:\.[0-9]+)*[A-Za-z0-9.+_-]*(?:[\s/].*)?$/i;
const isProductName = (value) => {
  if (typeof value !== 'string' || !value.trim()) return false;
  const text = value.trim();
  if (PRODUCT_KEYS.has(productKey(text))) return true;
  const m = PRODUCT_VERSION.exec(text);
  return !!(m && PRODUCT_KEYS.has(productKey(m[1])));
};
const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const looksLikeHostName = (value) => {
  if (typeof value !== 'string' || value !== value.trim()) return false;
  const text = value;
  // eslint-disable-next-line no-control-regex
  if (!text || text.length > 253 || /[\u0000-\u001f\u007f]/.test(text)) return false;
  const labels = text.split('.');
  return labels.every((label) => LABEL.test(label)) && !labels.every((label) => /^\d+$/.test(label));
};
const bestName = (rec) => {
  const words = serviceWords(rec), tls = Array.isArray(rec.names?.tls) ? rec.names.tls : [];
  const own = [rec.names?.netbios, rec.names?.rdp].find((x) => typeof x === 'string' && x.trim() && !words.has(x.trim().toLowerCase()));
  if (own) return own;
  return tls.find((x) => typeof x === 'string' && x.trim() && !words.has(x.trim().toLowerCase()) && looksLikeHostName(x) && !isProductName(x)) || '';
};
// NEXT 432 N5: as scanengine/inventory.py agent_status / agent_status_text: any status word but the register's four is
// `unknown` (never active, never "not reporting"), shown with the word cut to 40 characters, anything unprintable as '?';
// a record with no status at all predates statuses (only active agents were mapped then)
const KNOWN_AGENT = new Set(['active', 'disconnected', 'never_connected', 'pending']);
const SHOWN_WORD = 40;
const UNPRINTABLE = /[\p{C}\p{Z}]/u;                       // Python's str.isprintable(), the plain space aside: a close
// mirror (the browser's Unicode tables, not Python's UCD), display only: the state never depends on it (432 r1 NIT-3)
// Python's str.isspace() set, so blankness is str.strip()'s (String.trim() also strips U+FEFF and keeps \x1c-\x1f, \x85)
const PY_SPACE = /^[\t\n\v\f\r\x1c-\x1f \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]*$/;
export function agentState(rec) {
  if (!rec.wazuh_checked) return 'not-checked';
  const w = rec.wazuh;
  if (!w || typeof w !== 'object' || Array.isArray(w)) return 'absent';
  if (!Object.hasOwn(w, 'status')) return 'active';
  return KNOWN_AGENT.has(w.status) ? w.status : 'unknown';
}
export function agentLabel(rec) {
  const state = agentState(rec);
  if (state !== 'unknown') return AGENT_LABEL[state];
  const raw = rec.wazuh.status;
  if (typeof raw !== 'string' || PY_SPACE.test(raw)) return AGENT_LABEL.unknown;
  const shown = Array.from(raw).slice(0, SHOWN_WORD).map((c) => (c !== ' ' && UNPRINTABLE.test(c) ? '?' : c)).join('');
  return `${AGENT_LABEL.unknown} (${shown})`;
}

export function createFeed({ snapshot }) {
  // P2b: a live run swaps in a whole new snapshot of the same run on every changed poll (`load`), so these follow it
  let snap = snapshot || {};
  let events = Array.isArray(snap.events) ? snap.events : [];
  const lan = snap.shape === 'lan';
  const stageCatalog = (!lan && snap.meta?.stages) || Object.fromEntries(Object.entries(STAGE_WORDS).map(([k, plain]) => [k, { plain }]));
  const spanOf = (s, evs) => Math.max(Number(s.duration) || 0, evs.reduce((m, e) => (Number(e.t) > m ? Number(e.t) : m), 0));
  let duration = spanOf(snap, events);   // a run with no `finished` can have events past its duration
  let runEnd = Number(snap.duration);    // feedview's run_end as sent (spanOf may be later): an update stamped this is no step's end
  let topProgress = 0;                    // the highest live share shown for this run: the gate and the bar never go back (N4)

  const handlers = new Map();
  const on = (type, fn) => { if (!handlers.has(type)) handlers.set(type, new Set()); handlers.get(type).add(fn); return () => handlers.get(type).delete(fn); };
  const call = (fn, a) => { try { fn(a, state); } catch (err) { console.error('feed: a subscriber failed', err); } };
  const emit = (type, payload) => {
    for (const fn of handlers.get(type) || []) call(fn, payload);
    for (const fn of handlers.get('*') || []) call(fn, { type, ...payload });
  };

  const agentWord = snap.coverage?.agent?.word;
  // NEXT 496 r1: whether this run's own ports stage listed ports; every derived reason reads it
  const portsChecked = portsWereChecked(snap);
  const meta = {
    label: snap.label || '', sample: false, shape: lan ? 'lan' : 'analyst',
    site: snap.site || { id: '', display_name: '' }, engagement: snap.engagement || {}, scope: snap.scope || { allow: [], fragile: [] }, scope_known: snap.scope != null,   // T06b: a null scope is unknown, never an empty one (feedview.py)
    run: snap.run || {}, knowledge_base: snap.knowledge_base || null,
    authorisation: authOf(snap),                                  // SAFETY UI polish #16: a free run's D-24a record (feedview.free_authorisation), else null
    stop_unconfirmed: snap.stop_unconfirmed === true,            // SAFETY NEXT 162: the feed's one stop flag (false when missing); NEXT 187: loopback too
    not_exact_recorded: snap.not_exact_recorded === true,        // NEXT 278: the version-not-exact note's one source, both views (false when missing)
    siem: WORD_RAN.slice(0, 2).includes(agentWord) ? 'connected' : 'none',      // the SIEM is an optional add-on: unchecked agents mean none
    services: SERVICES, stages: stageCatalog, severities: SEVERITIES, duration,
    // NEXT 467: the Targets panel's rows, loopback only (the LAN shape keeps none, whatever a body carried)
    targets: lan ? [] : targetsOf(snap.targets), targets_refused: lan ? [] : refusedTargetsOf(snap.targets_refused),
    // NEXT 466(a): the counts no reader prints (scanengine/run.py COUNTS_NOT_SHOWN): the Analyst pipeline's Counts
    // panel leaves them out. The server sends the one tuple in the snapshot's meta; loopback only, like the catalogue
    // (the LAN snapshot has no `meta` at all).
    counts_not_shown: (!lan && Array.isArray(snap.meta?.counts_not_shown)) ? snap.meta.counts_not_shown.filter((k) => typeof k === 'string') : [],
  };

  let state;
  function view(rec, service, t) {
    return {
      id: rec.id, ip: rec.id, service, name: '', label: rec.id, vendor: rec.vendor || '', role: rec.role || 'unknown', role_label: ROLE_LABEL.unknown,
      unknown_why: null, seen: null,
      role_provisional: true, asset_class: 'unknown', seen_by: rec.seen_by || '', fragile: Boolean(rec.fragile), ports: [], open_ports: 0, products: [], os: '',
      agent: 'not-checked', agent_label: AGENT_LABEL['not-checked'], web: [], http: [], tls_issues: [], ssh: [], vulns: [], possible: [], kev: 0, findings: [], worst: null,
      found_t: t, updated_t: t, record: rec,
    };
  }
  function refresh(v) {                                      // re-derive the view from its raw record
    const rec = v.record;
    v.name = bestName(rec); v.label = v.name || v.id; v.vendor = rec.vendor || '';
    v.role = rec.role || 'unknown'; v.role_label = roleWords(v.role);
    // NEXT 496: the fixed reason beside "Not identified yet". A record that carries the server's
    // `unknown_why` key is answered (known role -> null): never derive over it, or the seeded
    // default record would claim "no open ports" before the role patch lands (review minor 6). A
    // record with no such key at all (older snapshot, hand-built test) is derived with the same rule,
    // and then the ports-stage answer is the fail-closed guard on "no open ports" (must-fix 1).
    const serverWhy = knownWhy(rec.unknown_why);
    v.unknown_why = v.role === 'unknown'
      // a valid server word, or its explicit null, is the answer; a foreign value is ignored and
      // derived (the fixed list is the only client-facing wording)
      ? (hasOwnWhy(rec) && (serverWhy !== null || rec.unknown_why === null)
        ? serverWhy : unknownWhyOf(rec, portsChecked))
      : null;
    // NEXT 270: a device no rule named may carry the engine's likely role (feedview, analyst view only): its label says "Likely …"
    // and its reason rides along; v.role stays 'unknown', so every count, group and filter reads what it read before
    const lk = rec.role_likely;
    v.role_likely = v.role === 'unknown' && lk && typeof lk === 'object' && typeof lk.label === 'string' && lk.label
      ? { label: lk.label, why: typeof lk.why === 'string' ? lk.why : '',
        ...(typeof lk.stage === 'string' && lk.stage ? { stage: lk.stage } : {}) } : null;   // NEXT 275: a mid-scan hint's stage
    if (v.role_likely) v.role_label = `Likely ${v.role_likely.label}`;
    // NEXT 395/406 (report/UI batch): the device behind the run's acknowledged gateway reads devicewords' words (named, so no
    // guess beside it); a maker the alias table lists carries its display brand. Analyst view only (feedview's role patch)
    const gw = typeof rec.gateway === 'string' && rec.gateway.trim() ? rec.gateway.slice(0, 160) : '';
    if (gw) { v.role_likely = null; v.role_label = gw; }
    // NEXT 495c (§9.1): the listener's hint shows only on an unknown device with no likely role (and no named gateway),
    // as a display label: v.role stays 'unknown', so every count, group and filter reads what it read before.
    v.seen = v.role === 'unknown' && !v.role_likely && !gw ? seenOf(rec) : null;
    v.brand = typeof rec.brand === 'string' && rec.brand.trim() ? rec.brand.slice(0, 40) : null;
    v.asset_class = classOf(rec, v.service);
    v.ports = rec.ports || []; v.open_ports = v.ports.length;
    v.products = [...new Set(v.ports.map(productText).filter(Boolean))];
    v.os = rec.smb?.os || rec.wazuh?.os || '';
    v.agent = agentState(rec); v.agent_label = agentLabel(rec);
    v.web = rec.web || []; v.http = rec.http || []; v.tls_issues = rec.tls_issues || []; v.ssh = rec.ssh || [];
    v.fragile = Boolean(rec.fragile);
    return v;
  }
  function relink() {                                        // which vulns and findings sit on which device
    // The one split of the rows (Swayam 25 Nov): v.vulns and state.headline are the confirmed and likely rows, the only ones that
    // count, colour or rank anything; v.possible holds the possible rows (listed apart); a ruled-out row is kept nowhere.
    state.headline = state.vulns.filter((r) => ['confirmed', 'likely'].includes(tierOf(r)));
    for (const v of state.devices.values()) { v.vulns = []; v.possible = []; v.findings = []; }
    for (const row of state.vulns) { const v = state.devices.get(row.device), t = tierOf(row); if (v && t === 'possible') v.possible.push(row); else if (v && t !== 'ruled_out') v.vulns.push(row); }
    for (const f of state.findings) for (const hit of f.devices || []) { const v = state.devices.get(hit.id); if (v) v.findings.push(f); }
    for (const v of state.devices.values()) { v.kev = v.vulns.filter((r) => r.kev).length; v.worst = worstSeverity(v.findings.map((f) => f.severity)); }
  }
  function recount() {                                       // device-side counts only: the vulnerability figures are state.totals
    const devices = [...state.devices.values()];
    const by_class = Object.fromEntries(ASSET_CLASSES.map((c) => [c.id, 0]));
    for (const v of devices) by_class[v.asset_class] += 1;
    const agents = { active: 0, silent: 0, unknown: 0, absent: 0, not_checked: 0 };
    for (const v of devices.filter((d) => d.service === 'lan')) {
      if (v.agent === 'active') agents.active += 1; else if (v.agent === 'absent') agents.absent += 1;
      else if (v.agent === 'not-checked') agents.not_checked += 1;
      else if (v.agent === 'unknown') agents.unknown += 1; else agents.silent += 1;   // NEXT 432 N6: never filed as silent
    }
    const lanDevices = devices.filter((d) => d.service === 'lan');
    state.counts = {
      probed: state.sweep.probed, targets: state.sweep.total,
      devices: devices.length, lan_devices: lanDevices.length, external_devices: devices.length - lanDevices.length,
      by_class, open_ports: devices.reduce((n, v) => n + v.open_ports, 0),
      services_identified: devices.reduce((n, v) => n + v.ports.filter((p) => p.product).length, 0),
      findings: state.findings.length,
      devices_with_findings: devices.filter((v) => v.findings.length).length,
      agents,
    };
  }
  function notes() {                                         // plain-language coverage notes, from the snapshot's coverage words
    const out = [];
    const rs = state.run.state;
    if (rs === 'stopped') out.push({ kind: 'stopped', text: 'The scan was stopped before it finished. The results are partial.' });
    if (rs === 'interrupted') out.push({ kind: 'stopped', text: 'The scan was interrupted before it finished. The results are partial.' });
    if (rs === 'failed') out.push({ kind: 'failed', text: 'The scan could not finish. The results are partial.' });
    if (rs === 'unreadable') out.push({ kind: 'failed', text: 'This scan\'s results could not be read.' });
    for (const [area, c] of Object.entries(state.coverage || {})) {
      const word = c?.word;
      if (!word || word === 'checked') continue;
      const label = AREA_LABELS[area] || area;
      // why (ui-1, frame.js bare()): on every area note, exactly the reason appended to text after its space, or null when none was;
      // the run-state notes above carry no area and no why (bare() reads why only on a note with an area)
      if (word === 'recorded by an import') { const why = c.reason || 'From an imported scan file, not a scan this console ran.'; out.push({ kind: 'import', area, text: `${label}: recorded by an import. ${why}`, why }); continue; }
      if (area === 'agent' && word === 'not checked in this scan') continue;     // the SIEM is optional: not connected is expected, not a gap
      // demo walk B14: a file the console could not read is named in the analyst's reason (feedview _problem: "inventory.json is
      // missing"); the notes reach the client's pages (Reports, the frame's note), so they say it as feedview.PLAIN_REASON does
      const why = c.state === 'missing' || c.state === 'unreadable' ? FILE_WHY : c.reason;
      out.push({ kind: word === 'partly checked' ? 'partial' : 'not-checked', area, text: `${label}: ${word}.${why ? ` ${why}` : ''}`, why: why || null });
    }
    return out;
  }
  function phase() {
    const rs = state.run.state;
    const total = lan ? Math.max(0, Number(state.run.steps) || 0) : state.stages.length;
    const running = state.stages.find((s) => s.state === 'running');
    const finished = state.stages.filter((s) => ['done', 'failed', 'skipped', 'stopped', 'partial'].includes(s.state)).length;
    if (rs === 'idle') return { text: 'Waiting to start', step: 0, total, live: false };
    // LAN live (LAN-LIVE-26N): no stage list reaches LAN, so no step index: the server's plain step sentence, and no whole-run share
    if ((rs === 'running' || rs === 'starting') && lan) return { text: (typeof snap.progress?.step_name === 'string' && snap.progress.step_name) || 'Scanning', step: 0, total: 0, live: true };
    if (rs === 'running' || rs === 'starting') return { text: running ? stageCatalog[running.name]?.plain || running.name : 'Working', step: Math.min(total, finished + 1), total, live: true };
    return { text: END_WORDS[rs] || 'Scan ended', step: total, total, live: false };
  }

  function blank() {
    return {
      sample: false, clock: 0, duration, progress: 0, shape: meta.shape, not_exact_recorded: meta.not_exact_recorded,
      run: { ...(snap.run || {}), state: 'idle', finished: null },
      totals: snap.totals || null, coverage: snap.coverage || {},
      stages: lan ? [] : (snap.run?.stage_order || []).map((name) => ({ name, state: 'queued', reason: null, counts: {}, started_t: null, finished_t: null, tool: stageCatalog[name]?.tool || '', does: stageCatalog[name]?.does || '', plain: stageCatalog[name]?.plain || name, files: [] })),
      current_stage: null, sweep: { probed: 0, total: 0 },
      devices: new Map(), vulns: [], headline: [], findings: [], diff: null, external: null,
      logs: [], audit: [], files: [], counts: {}, notes: [], phase: null, last_event: null, audit_note: lan ? null : snap.audit_note || null,
    };
  }

  function apply(e) {                                        // fold one recorded event into the state
    const t = Number(e.t) || 0;
    switch (e.type) {
      case 'run': state.run.state = e.state; if (e.finished) state.run.finished = e.finished; break;
      case 'stage': {
        const s = state.stages.find((x) => x.name === e.name);
        if (s) { s.state = e.state; s.reason = e.reason; s.counts = e.counts || {}; if (e.state === 'running') s.started_t = t; else s.finished_t = t; }
        state.current_stage = state.stages.find((x) => x.state === 'running')?.name || null;
        break;
      }
      case 'sweep': state.sweep = { probed: e.probed, total: e.total }; break;
      case 'device': {
        const rec = { names: { netbios: null, rdp: null, tls: [] }, ports: [], role: 'unknown', wazuh: null, wazuh_checked: false, ...structuredClone(e.record) };
        state.devices.set(e.id, refresh(view(rec, 'lan', t))); break;
      }
      case 'update': {
        const v = state.devices.get(e.id); if (!v) return;
        const patch = structuredClone(e.patch || {});
        if ('role_provisional' in patch) { v.role_provisional = patch.role_provisional; delete patch.role_provisional; }
        Object.assign(v.record, patch); refresh(v); v.updated_t = t;
        // NEXT 256: the first time each area's update came (feedview: its stage's own end, at()), for the step lines' stamp on LAN
        // review 9f429cdd N1: an update with no usable t gives no area time (never the 0 the fold above falls back to), and on LAN an
        // update stamped exactly the run's end (feedview at(): its stage recorded no end, so it took run_end) gives none either
        const ut = e.t == null || e.t === '' ? NaN : Number(e.t);
        if (typeof e.what === 'string' && Number.isFinite(ut) && !(lan && ut === runEnd)) { v.area_t ??= {}; if (!(e.what in v.area_t)) v.area_t[e.what] = ut; }
        break;
      }
      case 'vuln': state.vulns.push({ ...e.row, service: 'lan', t }); if (e.row?.cve && e.row.title) cveTitles.set(e.row.cve, e.row.title); if (e.row?.cve && (typeof e.row.vector === 'string' || typeof e.row.fixed === 'string')) cveFacts.set(e.row.cve, { vector: typeof e.row.vector === 'string' ? e.row.vector : null, fixed: typeof e.row.fixed === 'string' ? e.row.fixed : null }); break;
      case 'finding': state.findings.push({ ...e.finding, severity: severityKey(e.finding?.severity), service: 'lan', t }); break;
      case 'diff': state.diff = e.diff; break;
      case 'audit': state.audit.push({ t, stage: e.stage, ...e.line }); break;
      default: return;
    }
    state.last_event = { t, type: e.type };
  }

  function rebuild() {                                       // the state at the end of the run, with no events emitted
    state = blank(); cveTitles.clear(); cveFacts.clear();
    for (const e of events) apply(e);
    for (const [stage, lines] of Object.entries(snap.logs || {})) {      // analyst only: the tail of each stage's log
      const s = state.stages.find((x) => x.name === stage), at = s?.finished_t ?? duration;
      for (const text of lines) state.logs.push({ t: at, stage, stream: 'tool', text: String(text) });
    }
    for (const name of snap.files || []) state.files.push({ t: duration, stage: null, name });
    state.clock = duration;
    relink(); recount(); state.notes = notes(); state.phase = phase();
    state.progress = state.phase.live ? liveShare() : 1;
    state.step = state.phase.live ? stepWords() : null;
    state.progressKnown = !(state.phase.live && !state.phase.total);     // false on LAN live: the gate says "Scanning", never a made-up %
    state.liveStep = state.phase.live ? liveStepOf(snap.live_step) : null;   // feat/ui-live3: the running stage's live count (loopback only)
    state.liveEvents = state.phase.live ? liveEventsOf(snap.live_events) : [];  // Swayam 29 Nov 19:05: Happening now, from the run's files
    feed.state = state;
  }

  // The live share of the run: whole steps done plus the running step's own estimate (the server's progress_fields, capped at
  // 95 % and kept from going back per stage), over the fixed number of steps; kept at the highest value shown, so it never goes back.
  function liveShare() {
    const ph = state.phase, p = snap.progress || {};
    if (!ph.total) return topProgress;
    const pct = Number.isFinite(p.step_pct) && !p.step_over ? Math.max(0, Math.min(95, p.step_pct)) / 100 : (p.step_over ? 0.95 : 0);
    const share = Math.max(0, Math.min(0.99, (ph.step - 1 + pct) / ph.total));
    topProgress = Math.max(topProgress, share);
    return topProgress;
  }
  // The running step's estimate in words, from the server's fields only (no figure the engine did not give).
  function stepWords() {
    const p = snap.progress || {};
    if (p.step_over === true) return 'this step is taking longer than estimated';
    if (Number.isFinite(p.step_pct)) return p.step_pct === 0 ? 'this step has just started' : `this step about ${p.step_pct}% (estimate)`;   // one spelling (Live's 4%), never "about 0 %"
    return '';
  }
  // Swap in a newer snapshot of the same run (the live poll) and tell the pages what changed, as the events they already
  // handle: new devices, changed devices, new rows, stage and run changes, then a tick; `done` once the run has ended.
  // feat/ui-live3 (Swayam 29 Nov): app/livestep.py's count of what the running stage finished so far, read from the engine's own
  // files; kept only when every field has its shape (a count is a whole number >= 0, `now` device ids), else none: never a guess
  function liveStepOf(x) {
    const n = (v) => (Number.isInteger(v) && v >= 0 ? v : null);
    if (!x || typeof x !== 'object' || !['discover', 'ports', 'versions'].includes(x.stage)) return null;
    const out = { stage: x.stage, done: n(x.done), of: n(x.of), ports: n(x.ports), now: Array.isArray(x.now) ? x.now.filter((v) => typeof v === 'string') : [],
      pct: typeof x.pct === 'number' && Number.isFinite(x.pct) && x.pct >= 0 && x.pct <= 100 ? x.pct : null };
    if (out.of != null && out.done != null && out.done > out.of) out.of = null;
    return out.done == null && out.ports == null ? null : out;
  }
  // Swayam 29 Nov 19:05 (build 5): app/livestep.py's events, newest first; each kept only with its shape (a known kind, a device id,
  // whole-number ports, strings for words), the rest dropped: never a guess. The page names only devices this feed has.
  function liveEventsOf(xs) {
    const str = (v) => (typeof v === 'string' ? v.slice(0, 60) : ''), int = (v) => (Number.isInteger(v) && v >= 0 ? v : null);
    if (!Array.isArray(xs)) return [];
    return xs.slice(0, 14).flatMap((x) => {
      if (!x || typeof x !== 'object' || typeof x.device !== 'string' || !(Number.isFinite(x.t) && x.t >= 0)) return [];
      const base = { t: x.t, kind: x.kind, device: x.device };
      if (x.kind === 'ports' && Array.isArray(x.ports)) return [{ ...base, ports: x.ports.map(int).filter((p) => p != null), more: int(x.more) || 0 }];
      if (x.kind === 'services' && Array.isArray(x.services)) return [{ ...base, more: int(x.more) || 0,
        services: x.services.filter((s) => s && typeof s === 'object' && int(s.port) != null).map((s) => ({ port: s.port, name: str(s.name), product: str(s.product), version: str(s.version), guess: s.guess === true })) }];
      if (x.kind === 'web' && int(x.port) != null) return [{ ...base, port: x.port, status: int(x.status), server: str(x.server) }];
      if ((x.kind === 'tls' || x.kind === 'ssh') && int(x.port) != null) return [{ ...base, port: x.port }];
      if (x.kind === 'checking' && ['services', 'tls'].includes(x.what)) return [{ ...base, what: x.what, port: int(x.port) }];
      return [];
    });
  }
  // A different run, or a snapshot with no events list, is a full `reset`.
  function load(next) {
    if (!next || typeof next !== 'object' || !Array.isArray(next.events)) return false;
    const before = state, sameRun = (next.run?.id ?? null) === (snap.run?.id ?? null) && (next.site?.id ?? null) === (snap.site?.id ?? null);
    snap = next; events = next.events; duration = spanOf(snap, events); runEnd = Number(snap.duration);
    meta.stop_unconfirmed = snap.stop_unconfirmed === true;                        // SAFETY NEXT 162; NEXT 187: loopback too
    meta.not_exact_recorded = snap.not_exact_recorded === true;                    // NEXT 278
    meta.authorisation = authOf(snap);                                              // SAFETY UI polish #16
    meta.knowledge_base = snap.knowledge_base || null;                              // NEXT 354: the vulns step writes it after the boot snapshot; M2 reads it live
    meta.run = snap.run || {}; meta.duration = duration; meta.engagement = snap.engagement || {}; meta.scope = snap.scope || { allow: [], fragile: [] }; meta.scope_known = snap.scope != null;   // T06b: the empty lists stay for older readers; scope_known says whether they are real
    if (!sameRun) topProgress = 0;
    rebuild();
    if (!sameRun || !before) { emit('reset', {}); return true; }
    const after = state;
    for (const s of after.stages) { const o = before.stages.find((x) => x.name === s.name); if (!o || o.state !== s.state) emit('stage', { name: s.name, state: s.state }); }
    for (const [id, v] of after.devices) {
      const o = before.devices.get(id);
      if (!o) emit('device', { id, device: v });
      else if (JSON.stringify(o.record) !== JSON.stringify(v.record)) emit('update', { id, patch: {} });
    }
    for (const row of after.vulns.slice(before.vulns.length)) emit('vuln', { row });
    for (const f of after.findings.slice(before.findings.length)) emit('finding', { finding: f });
    if (JSON.stringify(before.diff) !== JSON.stringify(after.diff)) emit('diff', { diff: after.diff });
    if (before.run.state !== after.run.state) emit('run', { state: after.run.state });
    emit('tick', {});
    if (before.phase.live && !after.phase.live) emit('done', {});
    return true;
  }

  const feed = {
    meta, state: null, on,
    start() { rebuild(); emit('reset', {}); return feed; },
    load,
    devices: () => [...state.devices.values()],
    device: (id) => state.devices.get(id) || null,
    findingsFor: (id) => state.findings.filter((f) => (f.devices || []).some((d) => d.id === id)),
    get duration() { return duration; },
  };
  rebuild();
  return feed;
}

