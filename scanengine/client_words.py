"""Engine text in client words (NEXT 168, plan section 9, S3): a tool name becomes what it checks. One answer for the LAN
console (app/feedview.py, which imports every name back) and the client report's main file, which prints finding titles and
actions in these words; the annex keeps the technical words beside them. Moved from app/feedview.py, then given the determiner rule ("No SIEM
agent", never "No the SIEM agent"; review a3a6ec11 NIT-4)."""
import re

# B5: the drafts' TOOL_WORDS (rework/js/model.js:146), in order, plus arp-scan and sslscan. ASCII
# word boundaries, as the drafts' JS regexes have. Each tool-name pattern also takes an optional
# "the " in front of it, kept as written ("The nmap scan" -> "The scan scan"), so "the testssl.sh
# finding" reads "the TLS check finding", not "the the ..." (the pen, 24 Nov). Pattern 1 starts
# with its own `\s*` and takes none. The patterns and replacements are the drafts'; pattern 1 adds
# `(?<!\s)`, which matches the same text (see its note).
_THE = r"(?:\b(?P<lead>the) )?"
_TOOL_TABLE = (
    # `(?<!\s)`: tried only where a run of whitespace starts (the leftmost match is there anyway),
    # never again from each later space of the run, which was quadratic in the run's length
    (r"(?<!\s)\s*\(see the ssh-audit list in the appendix\)", " (the full list is in the report)"),
    (r"ssh-audit", "the SSH check"),
    (r"\bnmap\b", "the scan"),
    (r"\bnuclei\b", "the web check"),
    (r"\btestssl(\.sh)?\b", "the TLS check"),
    (r"\bwazuh\b", "the SIEM"),
    (r"\bnxc\b|NetExec", "the Windows check"),
    (r"\bhttpx\b", "the web check"),
    (r"\bnaabu\b", "the port scan"),
    (r"\barp-scan\b", "the network check"),
    (r"\bsslscan\b", "the TLS check"),
    # NEXT 495a (§9.5): the passive listener's binary and its two run.json row names read as one phrase, a belt
    # for method-note text only (the client report's tools table prints the row names raw, as every other row).
    # r2 F20: the optional suffix keeps "tcpdump-listen" from reading "the listener-listen".
    (r"\btcpdump(?:-listen(?:-timer)?)?\b", "the passive listener"))
# the literal each pattern needs (lower case): a pattern is tried only when one is in the text, so
# client_text stays linear (pattern 1's leading `\s*` would otherwise be retried from every space
# of a long run). A regex cannot match without its literal, so the table means exactly what it did.
_TOOL_KEYS = (("(see the ssh-audit list in the appendix)",), ("ssh-audit",), ("nmap",), ("nuclei",),
              ("testssl",), ("wazuh",), ("nxc", "netexec"), ("httpx",), ("naabu",), ("arp-scan",),
              ("sslscan",), ("tcpdump",))
_TOOL_WORDS = tuple((re.compile(p if i == 0 else f"{_THE}(?:{p})", re.IGNORECASE | re.ASCII), w)
                    for i, (p, w) in enumerate(_TOOL_TABLE))
assert len(_TOOL_KEYS) == len(_TOOL_WORDS)


# A determiner just before the tool name takes the place of the replacement's "the": "No Wazuh agent" reads "No SIEM agent",
# not "No the SIEM agent" (the pen, 29 Nov). "a"/"an" are left out: dropping "the" there would need the article changed
# too ("an nxc call"). Only the few characters before the match are looked at, so client_text stays linear.
_DETERMINER = re.compile(r"(?:^|[^A-Za-z0-9_])(?:no|any|each|every|this|that|its|their|your|our) $", re.IGNORECASE | re.ASCII)
_DET_SPAN = 7                                   # " every " / " their ": the longest determiner, its space and one before


def _after_determiner(text: str, at: int) -> bool:
    start = max(0, at - _DET_SPAN)
    return bool(_DETERMINER.search((" " if start == 0 else "") + text[start:at]))


def _keep_the(words: str):
    """The replacement, with a consumed "the " given back as it was written ("The scan ..."), and without its own "the"
    after a determiner ("No SIEM agent")."""
    def sub(m: re.Match) -> str:
        lead = m.groupdict().get("lead")
        if lead is not None:
            return lead + words[3:]                              # every such replacement starts "the "
        if words.startswith("the ") and _after_determiner(m.string, m.start()):
            return words[4:]
        return words
    return sub


_TOOL_SUBS = tuple((pattern, _keep_the(words)) for pattern, words in _TOOL_WORDS)


def client_text(s: str) -> str:
    """Engine text in client words: each tool name becomes what it checks. A pattern runs only
    when its literal is there (_TOOL_KEYS), and none is retried across a run of whitespace, so the
    cost grows with the text's length, not with its square."""
    out = s if isinstance(s, str) else ("" if s is None else str(s))
    low = out.lower()
    for (pattern, sub), keys in zip(_TOOL_SUBS, _TOOL_KEYS):
        if any(k in low for k in keys):
            new = pattern.sub(sub, out)
            if new != out:
                out, low = new, new.lower()
    return out
