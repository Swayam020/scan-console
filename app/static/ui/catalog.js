// catalog.js: the plain words the UI carries itself (P1): severities, service names and the plain
// word of each stage. Nothing here names a tool, a command, a log or a file: every file under
// app/static/ui is reachable from the LAN, so this file is written for a client to read.
// (The analyst's stage catalog, with its tool names, comes from the loopback feed's meta.stages.)

/** The engine's own verdict for one row (scanengine/report_vulns.py tier()): confirmed | likely | possible | ruled_out.
 *  The web-check hint never changes it. Kept here (no imports) so feed.js and model.js share the one copy. */
export function tierOf(row) {
  if (row.status === 'fixed by distro backport') return 'ruled_out';
  if (row.status === 'distro-patched, unverified') return 'possible';
  if (row.confidence === 'distro' || row.confidence === 'authenticated') return 'confirmed';
  return 'likely';
}

/** A service's product as the page prints it (item 4 #5). The engine's product often holds the version already
 *  ("OpenSSH for_Windows_9.5 protocol 2.0" with version "for_Windows_9.5"): the version is added only when it is missing. */
// sweep 3 (the rest of #5): a banner's underscores read as spaces ("OpenSSH for_Windows_9.5" -> "OpenSSH for Windows 9.5");
// display only: the engine's own product string (role, matching) is untouched
const tidy = (s) => String(s ?? '').replace(/_/g, ' ').replace(/\s+/g, ' ').trim();
export function productText(p) {
  const prod = tidy(p?.product), ver = tidy(p?.version);
  if (!prod) return ver;
  return !ver || prod.toLowerCase().includes(ver.toLowerCase()) ? prod : `${prod} ${ver}`;
}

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
  { id: 'vulns', group: 'Device engagement', name: 'Device vulnerabilities', status: 'live', says: 'Matches each service version to known vulnerabilities. A match from a version banner alone is marked "not confirmed".' },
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
