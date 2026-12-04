"""NEXT 401 (pen ruling 401-Q, 2 Dec): one machine with two interfaces that answered SSH on both with the same host key is one
device, not two.

A report-layer step after inventory.build, never inside it: autofragile.classify / judged_devices (the fragile marks and the
guard's hypervisor plan) read inventory.build as before, so nothing here can change which host a probe reaches. Its callers
are the ones that write what a reader counts: analyse (inventory.json, findings.json, the diff) and the vulnerability step
(vulns.json rows keyed by the merged device's id).

Two devices merge when (all of):
- each has at least one SHA256 host-key fingerprint (parsers.parse_ssh_audit), and their whole fingerprint sets are equal;
- no other device holds any of those keys (a key on 3+ devices is a cloned image or a maker's default key: a note only,
  NEXT 417 may make it a finding);
- their SSH software strings are equal;
- a second signal is present and equal on BOTH (pen Q-401-S, 2 Dec: ssh-audit does not prove a box holds the private key,
  so a copied public key alone is never enough): a name of the same kind (NetBIOS, RDP, or the TLS certificate names, a
  generated one such as localhost never counting: report_plan.GENERATED), or a shared MAC; a name missing on either side,
  or names that differ, is a note only;
- neither is fragile (a fragile device stays as the site and the scanner marked it).
Anything else that shares a key gets an evidence note and stays as it was."""
from __future__ import annotations

from collections import defaultdict

from scanengine.inventory import ACTIVE
from scanengine.report_plan import GENERATED
from scanengine import webgroup
from scanengine.scope import ip_key

KEY_SHOWN = 12          # base64 characters of a fingerprint an evidence line shows
NOTE_IDS_SHOWN = 8      # addresses a cloned-key note names; the rest are a count


def _first(values):
    return next((v for v in values if v), None)


def _union(values):
    return sorted({x for v in values for x in v or []})


def _ports(values):
    by_key: dict[tuple, dict] = {}
    for ports in values:
        for p in ports or []:
            held = by_key.get((p["port"], p["proto"]))
            if held is None or (held.get("unconfirmed") and not p.get("unconfirmed")):
                by_key[(p["port"], p["proto"])] = p         # a confirmed sighting beats a marked one (as build)
    return sorted(by_key.values(), key=lambda p: (p["proto"], p["port"]))


def _names(values):
    return {"netbios": _first(v.get("netbios") for v in values), "rdp": _first(v.get("rdp") for v in values),
            "tls": _union(v.get("tls") for v in values)}


def _carried(values):
    out: dict = {}
    for v in values:
        for t, tag in (v or {}).items():
            out.setdefault(t, tag)
    return dict(sorted(out.items()))


def _signing(values):
    """The worse answer of the two addresses: one that does not require SMB signing is a finding for the machine."""
    return "not-required" if "not-required" in values else _first(values)


SMB_WORST = ("smbv1", "null_auth", "dc")        # smb_facts' booleans: True on either address holds for the machine


def _smb(values):
    got = [v for v in values if isinstance(v, dict)]
    if not got:
        return None
    out = {k: next((v[k] for v in got if v.get(k) is not None), None) for k in dict.fromkeys(k for v in got for k in v)}
    for k in SMB_WORST:
        if any(v.get(k) is True for v in got):
            out[k] = True
    return out


def _wazuh(values):
    """The worse coverage of the two addresses (pen Q-401-S): an address with no agent leaves the machine without one; of
    two registrations, one that does not report wins."""
    if any(v is None for v in values):
        return None
    return next((v for v in values if isinstance(v, dict) and v.get("status") != ACTIVE), values[0])


def _concat(values):
    return [x for v in values for x in v or []]


def _previous(values):
    out = []
    for v in values:
        for a in v or []:
            if a not in out:
                out.append(a)
    return out


# every key inventory.build writes, and how two of its devices' values become one (the test pins the key set: a key build
# gains must get a rule here, never be taken from the first device in silence)
MERGE_RULES = {
    "id": lambda vs: vs[0],
    "ips": lambda vs: sorted({ip for v in vs for ip in v}, key=ip_key),
    "macs": _union,
    "vendor": lambda vs: _first(vs) or "",
    "os_family_guess": _first,
    "names": _names,
    "ports": _ports,
    "filtered_ports": _ports,      # NEXT 512: same (port, proto) de-dup rule
    "smb_signing": _signing,
    "smb": _smb,
    "wazuh": _wazuh,
    "wazuh_checked": lambda vs: all(vs),
    "previous_agents": _previous,
    "web": _union,
    "web_carried": _carried,
    "web_services": webgroup.merge,          # NEXT 335
    "http": lambda vs: sorted(_concat(vs), key=lambda h: (h["port"], h["url"])),
    "cdn": _first,
    "cdn_names": _union,
    "tls_issues": _concat,
    "ssh": _concat,
    "fragile": any,
    "hypervisor": _first,
    "role": _first,
    "evidence": _concat,
}


def _keys(d: dict) -> frozenset:
    return frozenset(f for a in d.get("ssh") or [] if isinstance(a, dict)
                     for f in a.get("fingerprints") or [] if isinstance(f, str))


def _software(d: dict) -> frozenset:
    return frozenset(a.get("software") or "" for a in d.get("ssh") or [] if isinstance(a, dict))


def _names_by_kind(d: dict) -> dict:
    """{kind: the device's names of that kind} for the kinds it has one of; a generated TLS name never counts."""
    n = d.get("names") if isinstance(d.get("names"), dict) else {}
    out = {}
    for kind in ("netbios", "rdp"):
        if isinstance(n.get(kind), str) and n[kind].strip():
            out[kind] = frozenset({n[kind].strip().lower()})
    tls = frozenset(x.lower() for x in n.get("tls") or [] if isinstance(x, str) and x.strip() and not GENERATED.search(x))
    if tls:
        out["tls"] = tls
    return out


def _second_signal(a: dict, b: dict) -> str | None:
    """None when a second signal agrees on both devices; else why not (pen Q-401-S)."""
    na, nb = _names_by_kind(a), _names_by_kind(b)
    common = set(na) & set(nb)
    if any(na[k] != nb[k] for k in common):
        return "different names"                  # names that disagree win over a shared MAC (product r0 SHOULD-3)
    # a shared MAC: build() (inventory._groups) has already made such addresses one device, so this holds only for a
    # list built some other way; kept so the rule reads as the pen worded it
    if set(a.get("macs") or []) & set(b.get("macs") or []):
        return None
    if not common:
        return "no name or MAC on both to confirm it (a copied public key alone is not enough)"
    return None


def _shown(key: str) -> str:
    kind, _, digest = key.partition(" ")
    return f"{kind} {digest[:len('SHA256:') + KEY_SHOWN]}"


def _why_not(a: dict, b: dict, holders: dict) -> str | None:
    """None when a and b are one machine; else why they stay two."""
    if any(len(holders[k]) > 2 for k in _keys(a)):
        return "one of its keys is on more devices"
    if _keys(a) != _keys(b):
        return "other host keys differ"
    if a.get("fragile") is True or b.get("fragile") is True:
        return "a fragile device is never merged"
    if _software(a) != _software(b):
        return "SSH software differs"
    return _second_signal(a, b)


def merge(devices: list) -> list:
    """devices (inventory.build's list) with each pair that is one machine by its SSH host keys made one device (the lower
    address keeps the id), and an evidence note on every device that shares a key without being merged. A list with no
    shared key is returned as it came."""
    holders: dict[str, list[int]] = defaultdict(list)
    for i, d in enumerate(devices):
        for k in _keys(d):
            holders[k].append(i)
    shared = {k: v for k, v in holders.items() if len(v) > 1}
    if not shared:
        return devices
    out = [dict(d, evidence=list(d.get("evidence") or [])) for d in devices]

    def note(x: int, line: str) -> None:
        if line not in out[x]["evidence"]:
            out[x]["evidence"].append(line)

    gone: set[int] = set()
    for key in sorted(shared):
        idx = [i for i in holders[key] if i not in gone]
        if len(holders[key]) > 2:
            # NEXT 423/419 safety r0 MINOR-2: bounded (every holder carries the note; the live view rebuilds it each poll)
            shown = [devices[i]["id"] for i in holders[key][:NOTE_IDS_SHOWN]]
            ids = ", ".join(shown) + (f" and {len(holders[key]) - len(shown)} more" if len(holders[key]) > len(shown) else "")
            for i in idx:
                note(i, f"same SSH host key {_shown(key)} on {len(holders[key])} devices ({ids}): a cloned image or a "
                        "maker's default key, not merged")
            continue
        if len(idx) < 2:
            continue
        i, j = idx
        why = _why_not(devices[i], devices[j], holders)
        if why is not None:
            line = f"{devices[i]['id']} / {devices[j]['id']}: same SSH host key {_shown(key)}, {why}: not merged"
            note(i, line)
            note(j, line)
            continue
        keep, drop = sorted((i, j), key=lambda x: ip_key(devices[x]["id"]))
        both = [out[keep], out[drop]]
        merged = {k: rule([d.get(k) for d in both]) for k, rule in MERGE_RULES.items()}
        merged["evidence"] = merged["evidence"] + [
            f"{devices[drop]['id']} merged with {devices[keep]['id']}: same SSH host key {_shown(key)} and the same SSH "
            "software (one machine on two addresses)"]
        out[keep] = merged
        gone.add(drop)
    return sorted((d for n, d in enumerate(out) if n not in gone), key=lambda d: ip_key(d["id"]))
