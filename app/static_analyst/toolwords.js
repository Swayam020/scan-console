// toolwords.js: tool names to plain words for the loopback console (the drafts' TOOL_WORDS, plus arp-scan and sslscan).
// Analyst bundle: served at /static/ui/analyst/ on the loopback instance only, never on the LAN.
export const TOOL_WORDS = [
  [/\s*\(see the ssh-audit list in the appendix\)/gi, ' (the full list is in the report)'],
  [/ssh-audit/gi, 'the SSH check'], [/\bnmap\b/gi, 'the scan'], [/\bnuclei\b/gi, 'the web check'],
  [/\btestssl(\.sh)?\b/gi, 'the TLS check'], [/\bwazuh\b/gi, 'the SIEM'], [/\bnxc\b|NetExec/gi, 'the Windows check'],
  [/\bhttpx\b/gi, 'the web check'], [/\bnaabu\b/gi, 'the port scan'], [/\barp-scan\b/gi, 'the network check'], [/\bsslscan\b/gi, 'the TLS check'],
];
export const clientText = (s) => TOOL_WORDS.reduce((t, [re, w]) => t.replace(re, w), String(s ?? ''));
