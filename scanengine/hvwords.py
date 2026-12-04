"""HYPERVISOR-CHECK-30N step 5d: the words for the one hypervisor read (plan v4 §6, words brief
/data/agentic/briefs/hvcheck-5d-words.md, pen 30 Nov).

The verdict always comes from run.json `hypervisor` (read fail-closed: run.hypervisor_record, inventory.hypervisor_of);
`hypervisor/<ip>.json` adds evidence only (review caa86a41 S1). Nothing here decides a verdict or a tier: it only says
what the record holds, and never more (review 463efb60). A cleared device reads "checked normally" only when every deep
stage was done and the version scan did not fail on it; otherwise the line names the stages that ran in the scan.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import unicodedata
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NAME_CAP = 120                       # a product name or Server header is the device's own text: cut, one line
RESULT_CAP = 256 * 1024              # a hypervisor/<ip>.json larger than this is not read

# R17 (CISA KEV catalog 2026.11.27): the two SLP flaws on ESXi that are known-exploited. CVE-2021-21974 (ESXiArgs) is NOT.
SLP_KEV = ("CVE-2019-5544", "CVE-2020-3992")
SLP_ESXIARGS = "CVE-2021-21974"
SLP_ACTION = ("SLP (port 427) is open on this VMware host. It is the service the 2023 ESXiArgs ransomware used "
              "(CVE-2021-21974); two other SLP flaws on ESXi (CVE-2019-5544, CVE-2020-3992) are on CISA's known-exploited "
              "list. If nothing here needs SLP, turn the SLP service off and patch to a fixed build.")
SLP_ACTION_NO_KEV = ("SLP (port 427) is open on this VMware host. It is the service the 2023 ESXiArgs ransomware used "
                     "(CVE-2021-21974). If nothing here needs SLP, turn the SLP service off and patch to a fixed build.")
SLP_RULE = "hypervisor-slp-open"

DEEP = ("versions", "smb", "web", "tls", "ssh")
RAN = ("done", "partial")
SIGNATURE_PORTS = (427, 443, 902, 5480, 8006)

UNREAD = "the answer could not be read"
UNCLEAR = "the answer did not clearly come from something else"
# a why that names what a sent request got back (hvread errors and judgements, the pipeline's own)
KEPT_WHY = {
    "timeout": "the one safe check got no answer (timed out)",
    "no_http": "the one safe check got no answer",
    "refused": "the connection was refused",
    "reset": "the connection failed",
    "tls": "the secure connection failed",
    "incomplete": "the answer was incomplete",
    "garbage": UNREAD, "too_large": UNREAD, "doctype": UNREAD, "unreadable": UNREAD,
    "status": UNCLEAR, "no_cert": UNCLEAR, "vcenter_bare": UNCLEAR,
    "stopped": "the scan was stopped before the check finished",
    # whys that do not say whether a request went out (review 9c144cb7 MUST-1): neutral words, counted apart
    "unreadable-record": "its record in this run could not be read",
    "read-failed": "the safe check did not complete",
    "read-phase-failed": "the safe check did not complete",
    "error": "the safe check failed",
    "read-once-rerun": "it was checked in an earlier try of this scan and that result is not used again",
    # review 7d987276 N4: a cleared read on one address of a device with an address no read went to
    "unread-address": "the safe check could not reach every address of it",
    # round 5b: SLP was its only VMware sign, which is never read, so what was read cannot rule VMware out (5d: one "so")
    "slp-kind": ("its only VMware sign was SLP, which the safe check does not read, and what it did read could not rule "
                 "VMware out"),
    # round 5c: a kind its ports matched had no read (its port was not confirmed open). device_line names the kind from
    # the record's `unread_kinds` (5d); these general words are for a record without it
    "kind-unread": ("its ports also matched another hypervisor kind, which the safe check could not read, and what it "
                    "did read could not rule that kind out"),
}
# stopped: hvwire stops before the connect, TLS or handshake; a device with several reads may have had one (review b90b204d)
UNSURE = {"unreadable-record", "read-failed", "read-phase-failed", "error", "stopped", "read-once-rerun"}
NO_READ = "Its ports looked like a hypervisor; no safe check was made in this scan, so it was left alone to be safe."
NOT_FINISHED = "Its ports looked like a hypervisor; the safe check did not finish, so it was left alone to be safe."
NO_NAME = "A hypervisor (its product name was not read)"
# the records whose words say a request was sent (method_sentence counts these as read; every other one as never read)
READ_KEPT = (set(KEPT_WHY) - UNSURE) | {"marker", "backstop-marker", "backstop-unbacked", "versions-backstop"}
# review 7d987276 M1: the site has not turned the read on (site.yml hypervisor_read): never read, counted as never read
CHECK_OFF = "Its ports looked like a hypervisor; the safe check is off for this site, so it was left alone to be safe."
# round 4 A2: a device whose only signature is SLP + HTTPS is never read (printers use SLP too): counted as never read
SLP_ONLY = ("Its ports looked like a hypervisor (SLP and HTTPS), but it was not read, because SLP alone also fits printers, "
            "so it was left alone to be safe.")
# review 7d987276 M3: the backstop's two whys; an older run.json's "versions-backstop" could be either: the neutral words
BACKSTOP_MARKER = ("Its answer to one safe check did not look like a hypervisor, but the version scan that followed did, "
                   "so it was left alone to be safe.")
BACKSTOP_UNBACKED = ("Its answer to one safe check did not look like a hypervisor, but the version scan that followed did "
                     "not back that answer up, so it was left alone to be safe.")


def _clean(value) -> str:
    """The device's own text as one short line, or "": control, format and line/paragraph-separator characters
    (Cc, Cf, Zl, Zp: bidi overrides, U+2028, C1) become spaces (review 463efb60 SHOULD-6)."""
    text = value if isinstance(value, str) else ""
    text = "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in text)
    return re.sub(r"\s+", " ", text).strip()[:NAME_CAP].rstrip()


def slp_kev(store, kb: dict | None) -> dict:
    """{"hv_slp_kev": {cve: bool}} for the run's knowledge_base when its KB has KEV loaded (kb["kev"] dated), else {}:
    no KEV list, no record, and slp_action keeps R17's clause."""
    if not (isinstance(kb, dict) and kb.get("kev")):
        return {}
    return {"hv_slp_kev": {cve: bool(store.is_kev(cve)) for cve in SLP_KEV}}


def slp_action(kb: dict | None) -> str:
    """The 427-on-ESXi action. The known-exploited clause rests on R17's check of the CISA list; it is dropped only when
    the run's record names both ids as booleans and one is False (pen 30 Nov, Q2 (b)). No KEV loaded, or any record
    that is not exactly that shape: kept (review 463efb60 MUST-3)."""
    got = kb.get("hv_slp_kev") if isinstance(kb, dict) else None
    if (isinstance(got, dict) and all(type(got.get(cve)) is bool for cve in SLP_KEV)
            and not all(got[cve] for cve in SLP_KEV)):
        return SLP_ACTION_NO_KEV
    return SLP_ACTION


def apply_slp_kev(findings, kb: dict | None):
    """The findings with the 427-on-ESXi action set by slp_action, every other finding as it is. analyse applies it
    once, before findings.json is written, so the report, the console and the Live feed read one text."""
    if not isinstance(findings, list):
        return findings
    action = slp_action(kb)
    return [{**f, "action": action} if isinstance(f, dict) and f.get("rule") == SLP_RULE else f for f in findings]


def _state(stages, name):
    got = stages.get(name) if isinstance(stages, dict) else None
    return getattr(got, "state", got)


def _ran(stages) -> list[str]:
    """The deep stages that ran in the scan ({name: state word}, or {name: StageState})."""
    return [s for s in DEEP if _state(stages, s) in RAN]


def _versions_failed(stages) -> set:
    got = stages.get("versions") if isinstance(stages, dict) else None
    counts = getattr(got, "counts", None)
    failed = counts.get("failed") if isinstance(counts, dict) else None
    return {f.get("ip") for f in failed if isinstance(f, dict)} if isinstance(failed, list) else set()


def checked_normally(stages, ips=()) -> bool:
    """Every deep stage done, and the version scan did not fail on any of these addresses."""
    mine = {ip for ip in ips if isinstance(ip, str)} if isinstance(ips, (list, tuple)) else set()
    return all(_state(stages, s) == "done" for s in DEEP) and not _versions_failed(stages) & mine


def _product_name(hv: dict) -> str | None:
    product = hv.get("product") if isinstance(hv.get("product"), dict) else {}
    return _clean(product.get("full_name")) or _clean(product.get("name")) or None


def _ipv4(ip) -> bool:
    try:
        return isinstance(ip, str) and str(ipaddress.IPv4Address(ip)) == ip
    except ValueError:
        return False


def evidence(run_dir: Path, ip) -> dict | None:
    """The last read's `answer` from hypervisor/<ip>.json (evidence only, never a verdict), or None when the address
    is not a canonical IPv4 literal, or the file is missing, not a regular file, too large, unreadable or not shaped
    like one. Never raises (review 463efb60 SHOULD-1)."""
    if not _ipv4(ip):
        return None
    path = Path(run_dir) / "hypervisor" / f"{ip}.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)     # a FIFO never blocks; a link is refused
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            raw = os.read(fd, RESULT_CAP + 1)
            while len(raw) <= RESULT_CAP:
                more = os.read(fd, RESULT_CAP + 1 - len(raw))
                if not more:
                    break
                raw += more
        finally:
            os.close(fd)
        if len(raw) > RESULT_CAP:
            return None
        answer = json.loads(raw.decode("utf-8"))["reads"][-1]["answer"]
    except (OSError, ValueError, KeyError, IndexError, TypeError, RecursionError):
        return None
    return answer if isinstance(answer, dict) else None


def device_line(hv, ports, stages, evidence: dict | None = None, ips=()) -> str | None:
    """One line for a device the hypervisor check looked at, or None when it was no candidate.
    hv: the device's `hypervisor` (inventory.hypervisor_of); ports: its open port numbers; stages: the run's stage
    states ({name: state word or StageState}); evidence: the last read's `answer` from its results file, when there
    is one; ips: the device's addresses (a version scan that failed on one is no "checked normally")."""
    if not isinstance(hv, dict):
        return None
    verdict, why = hv.get("verdict"), str(hv.get("why") or "")
    kinds = hv.get("kinds") if isinstance(hv.get("kinds"), list) else []
    if verdict == "confirmed":
        product = hv.get("product") if isinstance(hv.get("product"), dict) else {}
        name = _product_name(hv)
        if name and name.startswith("Proxmox") or not name and kinds == ["proxmox"]:
            version = _clean(product.get("version"))
            name = (f"Proxmox VE {version} (from its login page)" if version
                    else "Proxmox VE (version not shown on its login page)")
        name = name or NO_NAME
        protects = "the systems it manages" if product.get("api_type") == "VirtualCenter" else "the virtual machines on it"
        n = _requests(hv)       # review 72b4ecd2 SHOULD-2: no known count, no number
        read = "a safe check" if n is None else "one safe request" if n == 1 else f"{n} safe requests"
        return f"{name}, read with {read}. Deeper checks were left off to protect {protects}."
    if verdict == "cleared":
        seen = sorted({p for p in ports if type(p) is int and p in SIGNATURE_PORTS}) if isinstance(ports, list) else []
        port_words = " and ".join(str(p) for p in seen) or "its ports"
        ev = evidence if isinstance(evidence, dict) else {}
        said = f"HTTP {ev['status']}" if type(ev.get("status")) is int else "an answer"
        server = _clean(ev.get("server"))
        if server:
            said += f", server {server}"
        n = _requests(hv)       # review 72b4ecd2 NIT-1: a device read twice says so
        answer = f"Its answers to {n} safe checks" if n is not None and n > 1 else "Its answer to one safe check"
        head = (f"Its ports looked like a hypervisor ({port_words} open). {answer} did not come "
                f"from a hypervisor ({said}), so ")
        if checked_normally(stages, ips):
            return head + "it was checked normally."
        ran = _ran(stages)
        if ran:
            return head + f"it was not treated as a hypervisor; {', '.join(ran)} ran in this scan."
        return head + "it was not treated as a hypervisor; no deeper check ran in this scan."
    if verdict == "kept":
        if why == "backstop-marker":
            return BACKSTOP_MARKER
        if why in ("backstop-unbacked", "versions-backstop"):
            return BACKSTOP_UNBACKED
        if why == "check-off":
            return CHECK_OFF
        if why == "slp-only":
            return SLP_ONLY
        if why == "marker":
            return ("Its ports looked like a hypervisor and its answer carries a marker hypervisor products use, but did "
                    "not confirm one, so it was left alone to be safe.")
        if why == "kind-unread" and (names := _unread_names(hv)):
            return (f"Its ports looked like a hypervisor; its ports also matched {names}, which the safe check could not "
                    f"read (its port was not confirmed open), and what it did read could not rule {names} out, so it was "
                    "left alone to be safe.")
        if why in KEPT_WHY:
            return f"Its ports looked like a hypervisor; {KEPT_WHY[why]}, so it was left alone to be safe."
        return NO_READ
    if verdict == "reading":
        return NOT_FINISHED
    return NO_READ                       # anything else: never "checked"


KIND_NAMES = {"vmware": "VMware", "proxmox": "Proxmox"}


def _unread_names(hv: dict) -> str:
    """The product words for a kind-unread record's `unread_kinds` (round 5d), or "" when the field is missing, not a
    list, or holds a kind with no name here: then the general words, never a guessed product."""
    kinds = hv.get("unread_kinds")
    if not isinstance(kinds, list) or not kinds or not all(k in KIND_NAMES for k in kinds):
        return ""
    return " or ".join(KIND_NAMES[k] for k in sorted(set(kinds)))


def _was_read(hv: dict) -> str:
    """"read" (a request went out and its answer, or its failure, is known), "unsure" (the record cannot say:
    the run ended mid-read, a read failed before or after sending), or "never" (no request was planned)."""
    v, why = hv.get("verdict"), str(hv.get("why") or "")
    if v in ("confirmed", "cleared") or v == "kept" and why in READ_KEPT:
        return "read"
    if v == "reading" or v == "kept" and why in UNSURE:
        return "unsure"
    return "never"


def _n(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _requests(hv: dict) -> int | None:
    """The device's request count as the record wrote it (review 7d987276 M2), or None when it is not a plain count."""
    n = hv.get("requests")
    return n if type(n) is int and n >= 0 else None


def method_sentence(devices, stages) -> str | None:
    """Report §7: what the hypervisor check did, in counts. Devices a request went to are counted apart from candidates
    never read; only the non-zero parts; "checked normally" only when it holds for every cleared device. The request
    count is exact (review 7d987276 M2): it is printed only when every read device's record carries one."""
    hvs = [(d, d["hypervisor"]) for d in devices if isinstance(d, dict) and isinstance(d.get("hypervisor"), dict)] \
        if isinstance(devices, list) else []
    if not hvs:
        return None
    read = [(d, h) for d, h in hvs if _was_read(h) == "read"]
    unsure = sum(1 for _, h in hvs if _was_read(h) == "unsure")
    unread = len(hvs) - len(read) - unsure
    confirmed = sum(1 for _, h in read if h.get("verdict") == "confirmed")
    cleared = [d for d, h in read if h.get("verdict") == "cleared"]
    kept = len(read) - confirmed - len(cleared)
    parts = []
    if confirmed:
        parts.append(_n(confirmed, "was confirmed as a hypervisor", "were confirmed as hypervisors") + " and left alone")
    if kept:
        parts.append(_n(kept, "was", "were") + " left alone to be safe")
    if cleared:
        normal = all(checked_normally(stages, d.get("ips")) for d in cleared)
        n = len(cleared)
        tail = (("was checked normally" if n == 1 else "were checked normally") if normal else
                "was not treated as a hypervisor" if n == 1 else "were not treated as hypervisors")
        parts.append(f"{n} answered the safe check with an answer that did not come from a hypervisor, and {tail}")
    out = []
    if read:
        counts = [_requests(h) for _, h in read]
        sent = "" if None in counts else ", " + _n(sum(counts), "request", "requests")
        out.append("Devices whose ports looked like a hypervisor got a safe check first "
                   f"({_n(len(read), 'device', 'devices')}{sent}): " + "; ".join(parts) + ".")
    for count, tail_one, tail_many in ((unsure, "could not be checked to the end, so was left alone",
                                        "could not be checked to the end, so were left alone"),
                                       (unread, "was left alone without a check", "were left alone without a check")):
        if not count:
            continue
        tail = tail_one if count == 1 else tail_many
        out.append(f"{count} more {tail}." if out else
                   _n(count, "device whose ports looked like a hypervisor", "devices whose ports looked like a hypervisor")
                   + f" {tail}.")
    return " ".join(out)


# --- NEXT 168 R4: the method page's two hypervisor limit lines (briefs/hv-report-lines.md L1/L2, ui-4; pen's answers 30 Nov)
# The name each built-in signature (hvread.HYPERVISOR_SIGNATURES) is printed under; a test ties the two key sets, so a new
# signature cannot land without a name. Signatures that share a name are its alternatives ("or").
SIGNATURE_NAMES = {"hypervisor-esxi-auth": "VMware ESXi", "hypervisor-esxi-slp": "VMware ESXi",
                   "hypervisor-vcenter": "vCenter", "hypervisor-proxmox": "Proxmox VE"}
MISSED_TAIL = ("A hypervisor whose management ports are filtered or moved, and other hypervisors (for example Hyper-V, "
               "XCP-ng, Nutanix, KVM), are not recognised, so they were probed like any server. If your network has one, "
               "add its address to the site's fragile list (scope.fragile in the site folder) and the scanner will "
               "leave it alone.")
CLEARED_LINE = ("The safe check clears a device only when its answer shows no sign of a hypervisor. A hypervisor set up to "
                "hide those signs (for example a company certificate and a management page that gives a plain 'not "
                "found') can be cleared, and then it gets the normal checks. The version scan that follows looks for the "
                "same signs again and puts the device back if it finds any.")


def _and(parts: list[str]) -> str:
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def missed_line(signatures: dict | None) -> str:
    """L1, shown on every run whose ports stage ended done or partial (where the hand-off ran; r4c, pen DECIDE-NIGHT-30N
    item 7): the miss is invisible in the data, so it cannot depend on a find.
    The ports are the run's own record (RunState.signatures(), already read fail-closed), never typed here and never
    today's rules: a later report names what this run judged with. No record (an older run, a ports stage that did not
    finish, a record that does not read), or a signature without a name: the short sentence, naming no port."""
    from scanengine.run import hypervisor_signatures_record   # here: the one fail-closed reader of the record
    # pen's R4 read: a `when` with 0 or 2+ keys, an unknown key or bad ports must never raise and cost the report; the
    # reader returns None for anything odd, so the line names no port (RunState.signatures() already reads it so: twice
    # is cheap and keeps this function safe for any caller)
    signatures = hypervisor_signatures_record(signatures)
    if not signatures or any(s not in SIGNATURE_NAMES for s in signatures):
        return "The scanner recognises a hypervisor by its management ports (this run did not record which ones). " \
               + MISSED_TAIL
    by_name: dict[str, list[str]] = {}
    for sig, when in signatures.items():
        (key, ports), = when.items()
        ports = [str(p) for p in dict.fromkeys(ports)]          # review r4 NIT-3: a repeated port is named once
        if len(ports) == 1:
            alt = ports[0]
        elif key == "ports_all":                                # "902 with 443", "902 with 443 and 80"
            alt = ports[0] + " with " + _and(ports[1:])
        else:                                                   # "8006 or 8007", "8006, 8007 or 8008"
            alt = ", ".join(ports[:-1]) + " or " + ports[-1]
        by_name.setdefault(SIGNATURE_NAMES[sig], []).append(alt)
    named = [f"{name} ({', or '.join(alts)})" for name, alts in by_name.items()]
    return f"The scanner recognises a hypervisor by its management ports: {_and(named)}. " + MISSED_TAIL


def limit_lines(devices, signatures: dict | None, ports_ran: bool) -> dict:
    """The method page's L1 (`missed`, None unless the ports stage ended done or partial) and L2 (`cleared`, only when the safe check cleared
    at least one device: the inventory's record is the one after the version-scan backstop)."""
    cleared = isinstance(devices, list) and any(
        isinstance(d, dict) and isinstance(d.get("hypervisor"), dict) and d["hypervisor"].get("verdict") == "cleared"
        for d in devices)
    return {"missed": missed_line(signatures) if ports_ran else None,
            "cleared": CLEARED_LINE if cleared else None}
