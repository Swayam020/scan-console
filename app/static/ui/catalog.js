// catalog.js: the plain words the UI carries itself (P1): severities, service names and the plain
// word of each stage. Nothing here names a tool, a command, a log or a file: every file under
// app/static/ui is reachable from the LAN, so this file is written for a client to read.
// (The analyst's stage catalog, with its tool names, comes from the loopback feed's meta.stages.)

/** The engine's own verdict for one row (scanengine/report_vulns.py tier()): confirmed | likely | possible | ruled_out.
 *  The web-check hint never changes it. Kept here (no imports) so feed.js and model.js share the one copy. */
// every engine status that reads as tier "possible" (scanengine/vulnkb/model.py POSSIBLE_STATUSES)
export const POSSIBLE_STATUSES = ['distro-patched, unverified', 'possible, version banner only', 'client-side flaw, not on this server', 'disputed in NVD'];
/** NEXT 298 (VULN-ACCURACY-29N): what Likely means, in the report's words (scanengine/report_main.py LIKELY_WORDS). Every console place
 *  that defines Likely reads this one string; a version banner alone is Possible, never Likely. */
/** NEXT 317 (pen 1 Dec): what Confirmed means, the report's words (scanengine/report_main.py CONFIRMED_WORDS / _SHORT, pinned
 *  py == js). The build the service reports, never "installed": nothing reads inside the device. */
export const CONFIRMED_WORDS = "the operating system vendor's own security data lists the exact package build the service reports as affected";
export const CONFIRMED_SHORT = "the vendor's security data lists this exact build as affected";
export const LIKELY_WORDS = "the product's own build was read from the device, and that build is one the flaw affects";
export function tierOf(row) {
  if (row.status === 'fixed by distro backport') return 'ruled_out';
  // VULN-ACCURACY-29N: a banner row is possible whatever its status (no device reads critical or high from a banner alone)
  if (POSSIBLE_STATUSES.includes(row.status) || row.confidence === 'banner') return 'possible';
  if (row.confidence === 'distro' || row.confidence === 'authenticated') return 'confirmed';
  return 'likely';
}

// sweep 3 (the rest of #5): a banner's underscores read as spaces ("OpenSSH for_Windows_9.5" -> "OpenSSH for Windows 9.5");
// display only: the engine's own product string (role, matching) is untouched
const tidy = (s) => String(s ?? '').replace(/_/g, ' ').replace(/\s+/g, ' ').trim();
/** A service's product as the page prints it (item 4 #5). The engine's product often holds the version already
 *  ("OpenSSH for_Windows_9.5 protocol 2.0" with version "for_Windows_9.5"): the version is added only when it is missing. */
export function productText(p) {
  const prod = tidy(p?.product), ver = tidy(p?.version);
  if (!prod) return ver;
  return !ver || prod.toLowerCase().includes(ver.toLowerCase()) ? prod : `${prod} ${ver}`;
}
/** Why a possible row is listed apart (scanengine/report_vulns.py POSSIBLE_REASONS, the same words, the same order:
 *  known exploited first). */
export const POSSIBLE_WHY = {
  kev_banner_only: 'known exploited, version banner only: check first',
  banner_only: 'version banner only, vendor backports not checked: possible, needs a check',
  banner_header_only: 'version seen in the web server\'s response, exploitability not proven',
  not_server: 'affects the SSH client programs, not this SSH server',
  disputed: 'disputed in NVD: the vendor does not accept it as a flaw',
  unverified: 'the distribution has most likely patched it; not confirmed',
};
const POSSIBLE_SHORT = { kev_banner_only: 'known exploited, version banner only', banner_only: 'version banner only', banner_header_only: 'response version only', not_server: 'SSH client-side only', disputed: 'disputed in NVD', unverified: 'distro-patched, unverified' };
export const POSSIBLE_ORDER = Object.keys(POSSIBLE_WHY);
/** A possible row's reason code (report_vulns.reason); null for any other tier. */
export function possibleWhy(row) {
  if (tierOf(row) !== 'possible') return null;
  if (row.status === 'client-side flaw, not on this server') return 'not_server';
  if (row.status === 'disputed in NVD') return 'disputed';
  if (row.status === 'distro-patched, unverified') return 'unverified';
  if (row.disclosed_in === 'http-header') return 'banner_header_only';
  return row.kev ? 'kev_banner_only' : 'banner_only';
}
/** Possible rows in the order they are listed: known exploited banner-only first, then by reason. */
// a known-exploited row leads whatever its reason, then the reason order (report_vulns.unverified_groups)
export const possibleSort = (rows) => [...rows].sort((a, b) => (!!b.kev - !!a.kev) || (POSSIBLE_ORDER.indexOf(possibleWhy(a)) - POSSIBLE_ORDER.indexOf(possibleWhy(b))));
/** "2 known exploited, version banner only; 30 version banner only": how many possible rows sit apart, per reason. */
export function possibleSplit(rows) {
  const n = {}; for (const r of rows) { const k = possibleWhy(r); if (k) n[k] = (n[k] || 0) + 1; }
  return POSSIBLE_ORDER.filter((k) => n[k]).map((k) => `${n[k]} ${POSSIBLE_SHORT[k]}`).join('; ');
}
/** The reasons a set of possible rows carries, in order, as one line. */
export const possibleReasons = (rows) => [...new Set(possibleSort(rows).map((r) => POSSIBLE_WHY[possibleWhy(r)]).filter(Boolean))].join('; ');

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const STAGE_WORDS = {
  discover: 'Finding devices on the network',
  ports: 'Checking which network doors are open',
  versions: 'Identifying the services on each device',
  smb: 'Checking Windows file sharing',
  web: 'Checking web pages and exposed services',
  tls: 'Checking encryption (SSL / TLS)',
  ssh: 'Checking remote sign-in (SSH)',
  wazuh: 'Checking monitoring coverage',
  vulns: 'Matching known vulnerabilities',
  analyse: 'Scoring the findings',
  analyst: 'Writing analyst notes',
  report: 'Building the report',
};

// The plain word of each coverage area (the feed's coverage keys).
export const AREA_WORDS = {
  devices: 'Finding devices', ports: 'Open ports', services: 'Services and versions', smb: 'Windows file sharing',
  web: 'Web pages', tls: 'Encryption (SSL / TLS)', ssh: 'Remote sign-in (SSH)', agent: 'Monitoring agents',
  vulns: 'Known vulnerabilities', findings: 'Findings',
};

// What the Services page lists (name, what it says, whether it runs today).
export const SERVICES = [
  { id: 'lan', group: 'Scanners', name: 'LAN scanner', status: 'live', says: 'Finds every device on the office network, its open ports and its services.' },
  { id: 'external', group: 'Scanners', name: 'External scanner', status: 'preview', says: 'Scans the public addresses that you approve. Website names are not supported yet, so a site behind a content delivery network is not covered.' },
  { id: 'ssl', group: 'Scanners', name: 'SSL / TLS check', status: 'live', says: 'Checks encryption on every service that uses it: old protocols and known weaknesses.' },
  { id: 'web', group: 'Scanners', name: 'Web exposure check', status: 'live', says: 'Checks web pages for leaked files, exposed settings and AI services that answer without sign-in.' },
  { id: 'domain', group: 'Scanners', name: 'Domain enumeration', status: 'planned', says: 'Next: finds the names under your domains from public sources. Built, not switched on yet.' },
  { id: 'darkweb', group: 'Scanners', name: 'Dark web scanner', status: 'planned', says: 'Later: not built yet.' },
  { id: 'vulns', group: 'Device engagement', name: 'Device vulnerabilities', status: 'live', says: 'Matches each service version to known vulnerabilities. A match from a version banner alone is listed apart as possible.' },
  { id: 'agents', group: 'Device engagement', name: 'Agent coverage', status: 'live', says: 'Shows which devices have an active monitoring agent, and which have none or a silent one.' },
  { id: 'antivirus', group: 'Device engagement', name: 'Antivirus', status: 'planned', says: 'Needs an agent on the device. The scanner works from the network and cannot see inside a device.' },
  { id: 'os-updates', group: 'Device engagement', name: 'OS updates', status: 'planned', says: 'Needs an agent on the device.' },
  { id: 'disks', group: 'Device engagement', name: 'Data / disks', status: 'planned', says: 'Needs an agent on the device.' },
  { id: 'hardware', group: 'Device engagement', name: 'Hardware', status: 'planned', says: 'Needs an agent on the device.' },
  { id: 'software', group: 'Device engagement', name: 'Software', status: 'planned', says: 'Needs an agent on the device.' },
  { id: 'benchmarks', group: 'Device engagement', name: 'Cyber benchmarks', status: 'planned', says: 'Needs an agent on the device.' },
  { id: 'ai-autofix', group: 'Device engagement', name: 'AI AutoFix', status: 'planned', says: 'Later: not built yet.' },
  { id: 'mfa', group: 'Cloud', name: 'MFA status', status: 'planned', says: 'Next: not connected yet. Reading a cloud account needs a read-only login you create; the outside scan comes first.' },
  { id: 'cloud-sync', group: 'Cloud', name: 'Cloud sync', status: 'planned', says: 'Next: not connected yet. Reading a cloud account needs a read-only login you create; the outside scan comes first.' },
  { id: 'intune', group: 'Cloud', name: 'Intune', status: 'planned', says: 'Next: not connected yet. Reading a cloud account needs a read-only login you create; the outside scan comes first.' },
  { id: 'm365', group: 'Cloud', name: 'Microsoft 365 CIS benchmarks', status: 'planned', says: 'Next: not connected yet. Reading a cloud account needs a read-only login you create; the outside scan comes first.' },
  { id: 'ai-pentest', group: 'AI', name: 'AI pentesting', status: 'planned', says: 'Later: planned for a later release.' },
  { id: 'reports', group: 'Reports', name: 'Reports and run comparison', status: 'live', says: 'A report (web page and PDF) for every finished scan, and what changed since the scan before.' },
];
