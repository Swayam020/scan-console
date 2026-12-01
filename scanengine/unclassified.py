"""The devices a run gave no role to, and what a person could write for one of them (M7 Task 17).

Spec §8d step 4 asks for the unknown count as "a KPI that should fall run over run" and for a line
a reader can act on beside a host nothing recognises. This module answers both: `unknown` is which
devices, `suggest` is what a person could write, `site_rule_stub` is the block to paste.

`unknown` asks the engine's own role rule (`scanengine/roles.py`: `role`) rather than restating it, so
the count on a KPI and the rows a `role=unknown` filter keeps can never be counting different devices:
the word `unknown`, a null, an empty string and an inventory written before devices carried roles are
one fact answered in one place, read from one function by this module and by the console's table. It
used to import `app.web_hosts` for the answer, and to do it deferred, inside the function:
`app.web_hosts` imports `app.rundata`, which counts the KPIs with this module, so a module-level import
of the page was an import cycle and a web framework inside `scan report`, which needs nothing but this
file.

`suggest` is deterministic and code-free. It reads the `when` mappings it is handed — the shipped
role layer, `config/rules.yml`, with a site's own on top when the caller has one — and reports the
rules this device nearly satisfied, in the order the nearness is worth reading: a `ports_any` it
answers, a `ports_all` it misses by one port (`scanengine/rules.py:222`), a `vendor_regex` that
matched a role the device did not get, a `name_regex` one character from matching, and last, ports
descending, an open port no role mentions at all. It writes nothing, to a device or to disk, and
names no role the layer it was handed does not already contain: a suggestion is a candidate for a
person to paste into `sites/NAME/rules.yml` (or to answer by moving the host to `scope.fragile`),
never a guess the console acts on.
"""
import json
import re

from scanengine.roles import UNKNOWN, role as device_role      # see the module docstring
from scanengine.rules import RoleRule, matches

PORT_KEYS = ("ports_all", "ports_any")     # the conditions that name a port
# What a host name's one-character change may be: lower-case letters, digits and the two separators
# a hostname uses. A bounded alphabet keeps the near-miss check finite and reproducible.
EDIT_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-_"
MAX_NAME = 64     # a name this long is not one character away from anything a rule names


def unknown(devices: list[dict]) -> list[dict]:
    """The devices given no role, in the order the inventory holds them — the hosts table's own
    rule, so a KPI and that page's filter agree about what "no role" means by construction."""
    return [d for d in devices if device_role(d) == UNKNOWN]


# --- reading one device, junk and all --------------------------------------------------------

def _text(device: dict, key: str) -> str:
    """A device's string field, or "": an inventory may hold a null or a list where text belongs."""
    value = device.get(key)
    return value if isinstance(value, str) else ""


def _open_ports(device: dict) -> set[int]:
    """The port numbers this device answered on; a record with no port list opens nothing."""
    ports = device.get("ports")
    if not isinstance(ports, list):
        return set()
    return {p["port"] for p in ports if isinstance(p, dict) and type(p.get("port")) is int}


def _names(device: dict) -> list[str]:
    """Every name this run has for the device; an inventory written before devices carried names
    has none, and then no `name_regex` is one character from anything."""
    names = device.get("names")
    if not isinstance(names, dict):
        return []
    got = [names.get("netbios"), names.get("rdp")]
    got += names.get("tls") if isinstance(names.get("tls"), list) else []
    return [n for n in got if isinstance(n, str) and n]


def _ports_of(value) -> list[int]:
    """A `ports_all`/`ports_any` value's port numbers. `_check_when` has refused a file whose ports
    are not these, so this only keeps a hand-built role list from raising here."""
    return [p for p in value if type(p) is int] if isinstance(value, list) else []


def _listed(ports) -> str:
    """Ports as a reader reads them: ascending, comma-separated, no markup."""
    return ", ".join(str(p) for p in sorted(ports))


def _offer(rule: RoleRule, evidence: str, because: str) -> dict:
    """One suggestion: the rule's own role and its own `when`, whole, and the two sentences that say
    why it is being offered for this device."""
    return {"role": rule.role, "when": dict(rule.when), "evidence": evidence, "because": because}


def _rest_holds(rule: RoleRule, device: dict, subject: str) -> bool:
    """NEXT 316: every condition of `rule` but `subject` (the one a near miss reads) holds for the device, as the engine's own
    matcher reads it, so a pasted rule would give the device its role once that one is settled: a site rule pairing a maker
    with ports_all, a name, a product or ports_none is offered only to a device it fits (NEXT 308 and 315 checked only the
    ports beside a maker). A record matches cannot read (junk) gets no offer, never an error. One known gap: a `role_in`
    condition reads the page's "unknown" where analyse reads None (inventory.py), so `role_in: [unknown]` may be offered
    here and never apply; no shipped rule asks it (review 6abaa88e NIT-1)."""
    rest = {k: v for k, v in rule.when.items() if k != subject}
    if not rest:
        return True
    try:
        return matches(device, rest)
    except (KeyError, TypeError, AttributeError, re.error):
        return False


# --- the four near misses, and the port nobody mentions --------------------------------------

def _answers_on(rule: RoleRule, device: dict, auto: bool = False) -> dict | None:
    """The device answers on a port this rule asks for, so the shipped rule is the answer whole — it
    simply never got to this device, which is why a site may want it as a rule of its own. NEXT 308: only a rule
    that asks for nothing else (a `vendor_regex` beside the port, as network-device's, is a condition the device must
    also meet; the maker's own offer is `_vendor_of_a_role`)."""
    if set(rule.when) != {"ports_any"}:
        return None
    hit = _open_ports(device) & set(_ports_of(rule.when.get("ports_any")))
    if not hit:
        return None
    return _offer(rule, f"{_listed(hit)} open",
                  f"the shipped rules call a host answering on {_listed(hit)} {rule.role}; a site "
                  f"rule of its own says so for this one")


def _one_port_short(rule: RoleRule, device: dict, auto: bool = False) -> dict | None:
    """A `ports_all` rule this device misses by ONE port — the role it nearly got, named with the
    port it is missing, which is the one thing a person can go and check."""
    want = set(_ports_of(rule.when.get("ports_all")))
    missing = want - _open_ports(device)
    if len(missing) != 1 or not want - missing or not _rest_holds(rule, device, "ports_all"):
        return None
    return _offer(rule, f"{_listed(want - missing)} open, {_listed(missing)} not seen",
                  f"this device is one port short of the shipped {rule.role} rule "
                  f"({_listed(want)}): check whether {_listed(missing)} was filtered or never "
                  f"scanned before pasting this to give it {rule.role} anyway")


AUTO_NOTE = "this host is treated as fragile automatically, so it was only port-listed"


def _is_auto(device: dict, auto_fragile) -> bool:
    """The device has an address the scanner judged fragile (and the site's own list does not name:
    the caller passes only those). Its advice never offers scope.fragile: it is already treated so."""
    ips = device.get("ips")
    return any(ip in auto_fragile for ip in ips if isinstance(ip, str)) if isinstance(ips, list) else False


def _vendor_of_a_role(rule: RoleRule, device: dict, auto: bool = False) -> dict | None:
    """A `vendor_regex` that matched a device the rule's role did not go to: the evidence quotes the regex it matched, so a
    reader can see why this role is being offered. Since NEXT 316 the rest of the rule must hold too, so on the console's
    page (unknown devices, judged by the rules analyse used) this offer appears only when the rules changed after the run
    or the inventory predates roles; a caller handing another role's device sees it whenever an earlier rule won."""
    want = rule.when.get("vendor_regex")
    vendor = _text(device, "vendor")
    if not want or not vendor or _text(device, "role") == rule.role:
        return None
    try:
        matched = re.search(want, vendor)
    except re.error:                            # a site layer's own typo: no suggestion, no raise
        return None
    if not matched or not _rest_holds(rule, device, "vendor_regex"):     # NEXT 308/315/316: pasted, it must apply
        return None
    return _offer(rule, f'vendor "{vendor}" matches {want}',
                  f"the shipped {rule.role} rule names this vendor and this device did not get "
                  f"that role: a site rule of its own gives it" +
                  (f"; {AUTO_NOTE}" if auto else ", or scope.fragile excuses it"))


def _edits(name: str) -> list[str]:
    """Every string one insert, delete or substitute of one EDIT_ALPHABET character away from
    `name`, shortest first — what "one character from matching" means, spelled out and finite."""
    out = [name[:i] + name[i + 1:] for i in range(len(name))]
    out += [name[:i] + c + name[i + 1:] for i in range(len(name)) for c in EDIT_ALPHABET]
    return out + [name[:i] + c + name[i:] for i in range(len(name) + 1) for c in EDIT_ALPHABET]


def _one_character_from(rule: RoleRule, device: dict, auto: bool = False) -> dict | None:
    """A `name_regex` a name would match after one character's difference: close enough for a
    person to read the name again, too close to call a host what it is nearly called."""
    want = rule.when.get("name_regex")
    if not want:
        return None
    try:
        pattern = re.compile(want)
    except re.error:
        return None
    if not _rest_holds(rule, device, "name_regex"):
        return None
    for name in _names(device):
        if len(name) > MAX_NAME or pattern.search(name):
            continue                            # already matching: that role is no suggestion here
        near = next((e for e in _edits(name) if pattern.search(e)), None)
        if near is not None:
            return _offer(rule, f'name "{name}" is one character from {want}: {near!r} matches',
                          f"a name this close to the shipped {rule.role} rule is worth reading "
                          f"again: say which of the two is wrong" +
                          (f"; {AUTO_NOTE}" if auto else ", or scope.fragile excuses it"))
    return None


def _nobody_mentions(ports: set[int], roles: list[RoleRule], auto: bool = False) -> list[dict]:
    """Each open port no role in either layer names, highest port first. The port is the fact and
    the role is the question, so this one carries `unknown` and the port as its condition: the only
    suggestion that is not a shipped rule, and it still invents no role."""
    mentioned: set[int] = set()
    for rule in roles:
        for key in PORT_KEYS:
            mentioned |= set(_ports_of(rule.when.get(key)))
    return [{"role": UNKNOWN, "when": {"ports_any": [port]},
             "evidence": f"{port} open and no shipped rule names it",
             "because": f"only a person can say what answers on {port}: name it a role in "
                        f"sites/NAME/rules.yml" +
                        (f"; {AUTO_NOTE}" if auto else ", or move the host to scope.fragile")}
            for port in sorted(ports - mentioned, reverse=True)]


READERS = (_answers_on, _one_port_short, _vendor_of_a_role, _one_character_from)


def suggest(device: dict, roles: list[RoleRule], auto_fragile=frozenset()) -> list[dict]:
    """What a person could write for this device, most specific answer first: every rule they were
    handed that this device answers, nearly answers or nearly gets by name, then every open port
    none of them mentions, highest first. Read-only and repeatable, so a page may run it over an
    inventory as many times as it renders. `auto_fragile` is the addresses the scanner judged fragile
    that the site's own list does not name: for a device holding one, the advice says the host is
    treated as fragile automatically and never offers `scope.fragile`."""
    auto = _is_auto(device, auto_fragile)
    got = [s for read in READERS for rule in roles for s in [read(rule, device, auto)] if s]
    got += _nobody_mentions(_open_ports(device), roles, auto)
    seen: set[tuple] = set()
    out = []
    for s in got:                               # one suggestion per role and condition, first wins
        key = (s["role"], json.dumps(s["when"], sort_keys=True))
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


# --- a suggestion as the lines a person pastes -------------------------------------------------

def _when_line(when: dict) -> str:
    """One `when` as a flow mapping on one line, its values quoted as JSON writes them (JSON is
    YAML): the condition a reader sees is the condition that parses, and neither a regex nor a port
    list can break the line it sits on."""
    return "{ " + ", ".join(f"{key}: {json.dumps(value)}" for key, value in when.items()) + " }"


def site_rule_stub(suggestions) -> str:
    """The suggestions as the block a person pastes under `roles:` in `sites/NAME/rules.yml`: each
    `because` as the comment above the two lines it explains, so the paste carries its own reason.
    `""` for nothing to paste, which a page prints as no block rather than as an empty header."""
    lines: list[str] = []
    for s in suggestions:
        lines += [f"# {s['because']}", f"- role: {s['role']}", f"  when: {_when_line(s['when'])}"]
    return "".join(f"{line}\n" for line in lines)
