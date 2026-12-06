"""The vulns step: look this run's services up in the local vulnerability KB -> vulns.json.

Runs after the scan stages and before analyse (pipeline), and again on `scan rebuild` / `scan
import-harness`. Local and deterministic: no network, no SIEM (works with `siem: none`); the KB is
opened read-only. A missing or empty KB skips the step with a note that says how to get one; a
file that is not a KB fails the step with the reason. Neither ever stops the run. A step that
does not finish sets an earlier vulns.json aside as vulns.stale.json (renamed, not deleted), so a
rebuild without a KB never attaches, renders or fires rules on rows from another lookup. A
vulns.json that exists but cannot be parsed is `UNREADABLE`, not no rows: the report says the CVE
results are unreadable, never that the lookup did not happen.

vulns.json is {"knowledge_base": {...}, "vulns": [rows], "ruled_out": [rows]}: the rows are
scanengine.vulnkb.model's VulnFinding.to_json(), sorted; knowledge_base dates the KB's feeds
from its meta rows. ruled_out is the CVEs the distro layer decided fixed by a backport
(RuledOut.to_json()): the negative that was looked up and decided, never a finding, never a
rule input, never a risk total. A run from before the key has none, which reads as "not
recorded" (`load_ruled_out` -> None), never as none ruled out. A bare array (written before
the date line) still loads.

The services are the inventory's port records (inventory.build): the nmap product string as the
banner, nmap's CPEs and version. NEXT 461 adds one per (device, web port, product) whose full
version the web server's response already disclosed (a Server header or a httpx tech entry, which
can also read the served page; both stored on the device's own http rows): the same banner matcher
reads it, the finding carries `disclosed_in: "http-header"` and `disclosed_as` (the product text
the response named), and it keeps the banner-only treatment (possible, never counted).
No probe is added; nmap's row wins when it already named the same product with a usable version.
Matching, confidence and the KEV/EPSS join are
scanengine.vulnkb.model.analyse_vulns_all; nothing is decided here. A port with neither is
passed over, and counted (`services_without_product`), so a step that matched nothing cannot be
read as a step that looked everything up and found the network clean.
"""
import json
import os
import re
import sqlite3
import sys
from email.utils import parsedate_to_datetime
from dataclasses import dataclass, field
from pathlib import Path

from scanengine.vulnkb.header_products import DISCLOSED_IN, header_versions, product_for_name
from scanengine.vulnkb.match_banner import inexact_version, parse_cpe
from scanengine import hvwords, webkev
from scanengine.vulnkb.model import analyse_vulns_all
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import FEED_CHECK_NAMES, FEED_CHECKS_SINCE, VulnStore
from scanengine.vulnkb.update import VULNKB_TABLES, default_store_path

VULNS_JSON = "vulns.json"
STALE_JSON = "vulns.stale.json"
KB_ENV = "SCAN_VULNKB"          # a KB somewhere else than ~/.local/share/scan-console/
GET_A_KB = "run `scan update-kb` (online) or `scan import-kb` (offline bundle) first"


class _Unreadable:
    """The third answer a vulns.json can give, beside its rows and beside `None` — the same shape
    app/rundata.py uses for a run's other artefacts."""

    def __repr__(self) -> str:
        return "UNREADABLE"


UNREADABLE = _Unreadable()


@dataclass
class VulnsResult:
    state: str                   # done | skipped | failed
    reason: str | None = None
    counts: dict = field(default_factory=dict)


def kb_path() -> Path:
    env = os.environ.get(KB_ENV)
    return Path(env) if env else default_store_path()


def kb_meta_rows():
    """The KB's meta rows in the shape the doctor dates them — `(feed, retrieved_at)` pairs, the two
    fields of a `VulnStore.iter_meta()` row (`scanengine/vulnkb/store.py:118-121`) — of the store
    `kb_path()` names, so every reader that dates this host's knowledge dates one file: the run's gate
    and `scan doctor` (`scanengine/cli.py`: `_kb_rows` is this) and the console's launch gate
    (`app/web_scans.py`: `_gate_lines`), which would otherwise tell the operator about a stale KB only
    once the run it started has refused and died. None when there is nothing to date: no store file,
    or one that will not open. Both are the KB check's own line to
    say, and a store this reader cannot open is one `scan: warning:` line on stderr, never a traceback
    on the caller's — the same line wherever the KB is opened, so a page view says what the command
    would have said rather than nothing."""
    path = kb_path()
    if not path.is_file():
        return None
    try:
        store = VulnStore.open_readonly(path)
    except sqlite3.Error as exc:
        print(f"scan: warning: {path}: the vulnerability KB would not open ({exc})",
              file=sys.stderr)
        return None
    try:
        return [(meta.feed, meta.retrieved_at) for meta in store.iter_meta()]
    finally:
        store.close()


def _matchable(p: dict) -> bool:
    """Whether the lookup can do anything with this port: an nmap product string or a CPE."""
    return bool(p.get("product")) or any(isinstance(c, str) and c for c in p.get("cpes") or [])


def ports_without_product(devices: list[dict]) -> int:
    """Ports the lookup passed over for want of a product string or a CPE. Counted, because
    `services: 0` otherwise reads as "looked every service up, nothing matched" when it means
    "there was nothing to match" (audit item 12)."""
    return sum(1 for d in devices for p in d.get("ports") or [] if not _matchable(p))


def _nmap_version(p: dict) -> str | None:
    """The version the nmap port itself can be matched on: the port's version (unless it names no
    one version or does not start with a digit), else its CPE's. None means the port contributes
    no banner row (match_banner.service_version's own rule)."""
    version = p.get("version")
    if version:
        return version if version[0].isdigit() and not inexact_version(version) else None
    for cpe in p.get("cpes") or []:
        parsed = parse_cpe(cpe) if isinstance(cpe, str) else None
        if parsed is not None and parsed.version and parsed.version[0].isdigit():
            return parsed.version
    return None


def _nmap_products(device: dict) -> set[tuple]:
    """(port, vendor, product) every product the nmap side already named *with a version it can
    match* for this device: its application CPEs, or its product string through the same header
    table ("Apache httpd"). A header row for one of these adds nothing: nmap's own row is the one
    the lookup matches (461 ruling 6). A product nmap named with no usable version matches nothing,
    so it does not hide the header's full version."""
    out = set()
    for p in device.get("ports") or []:
        if _nmap_version(p) is None:
            continue
        port = p.get("port")
        for cpe in p.get("cpes") or []:
            parsed = parse_cpe(cpe) if isinstance(cpe, str) else None
            if parsed is not None:
                out.add((port, parsed.vendor, parsed.product))
        for vendor, product in product_for_name(p.get("product")) or ():
            out.add((port, vendor, product))
    return out


def header_services(devices: list[dict]) -> list[ObservedService]:
    """NEXT 461: one per (device, web port, product) whose version the web server's response already
    discloses (the Server header's `webserver` or a `tech` entry, both off the device record's http rows).
    The banner is the raw header text, so a distro token it names ("(Ubuntu)") still points the row
    at the distro layer exactly as an nmap banner would; the synthetic CPE carries the full version
    so the ordinary banner matcher reads it. nmap's ports and the services it already named are
    skipped: no probe is added, nothing new is sent, and nmap always wins a duplicate."""
    out = []
    for d in devices:
        nmap = _nmap_products(d)
        seen = set()
        for h in d.get("http") or []:
            if not isinstance(h, dict):
                continue
            port = h.get("port")
            if type(port) is not int:
                continue
            for hp in header_versions(h.get("webserver"), h.get("tech")):
                key = (port, hp.vendor, hp.product)
                if key in nmap or key in seen:
                    continue
                seen.add(key)
                cpe = f"cpe:2.3:a:{hp.vendor}:{hp.product}:{hp.version}:*:*:*:*:*:*:*"
                out.append(ObservedService(device=d["id"], port=port, banner=hp.banner, cpe=cpe,
                                           cpes=(cpe,), version=hp.version, service="http",
                                           disclosed_in=DISCLOSED_IN,
                                           disclosed_as=hp.disclosed_as))
    return out


def observed_services(devices: list[dict]) -> list[ObservedService]:
    """One per port that has a product string or a CPE to match, in device, then port order; then
    the versions the web server's response disclosed on a web port nmap could not name (NEXT 461). The nmap
    services come first, so the first-wins (device, port, cve) key keeps nmap's row."""
    out = []
    for d in devices:
        for p in d.get("ports") or []:
            if not _matchable(p):
                continue
            product = p.get("product") or ""
            cpes = tuple(c for c in p.get("cpes") or [] if isinstance(c, str) and c)
            out.append(ObservedService(device=d["id"], port=p.get("port"), banner=product,
                                       cpe=None, cpes=cpes, version=p.get("version") or None,
                                       service=p.get("service") or None))
    out.extend(header_services(devices))
    return out


def version_not_exact(devices: list[dict]) -> list[dict]:
    """FIX 2: the ports the lookup could match (a product or a CPE) whose version field names no one version ("10.3.23 or
    earlier", "3.X - 4.X"): the matcher leaves them unmatched, and this says so, port by port, in device then port order.
    The UI's drawer and the report read it as "version not exact (<version>): not matched". NEXT 274b: with the port's proto,
    so a tcp and a udp port with the same number are told apart (a row from a run before 274b has none)."""
    return [{"device": d["id"], "port": p.get("port"), "proto": p.get("proto"), "version": p.get("version")}
            for d in devices for p in d.get("ports") or [] if _matchable(p) and inexact_version(p.get("version"))]


_ISO_DAY = re.compile(r"^(\d{4}-\d{2}-\d{2})")


def _day(meta) -> str | None:
    """A feed's date: the publisher's (an ISO stamp, an HTTP Last-Modified date, EPSS's score
    date) when the meta row has one, else the day it was retrieved."""
    for value in (meta.last_modified, meta.retrieved_at):
        if not value:
            continue
        m = _ISO_DAY.match(value.strip())
        if m:
            return m.group(1)
        try:
            return parsedate_to_datetime(value).date().isoformat()
        except (TypeError, ValueError, IndexError):
            continue
    return None


# NEXT 470 r1: the `checked` value of a feed that holds data but has no stamp, in a store whose
# feed_checks table has lost its 'since' row (tampered): no date the cover can read, so it says stale
CHECK_UNKNOWN = "unknown"


def kb_as_of(store: VulnStore) -> dict:
    """The KB's feed dates from its meta rows. NVD: the newest of its feeds (the yearly files and
    the modified feed); OVAL: one date per release and kind; KEV; EPSS (its score date). `checked`
    (NEXT 470) is apart: per feed, when its refresh last SUCCEEDED (a 304 included) — the cover
    marks a feed stale from this, never from the feed's own date. All None for a store written
    before the stamp existed (or with a table of another layout): no claim. r1 (safety r0 MINOR-1):
    a feed that holds data (a meta row or a data row) but has no stamp reads as checked when the
    table was made ('since'), so
    a feed that never succeeded since stamps began goes stale on the same rule; with no readable
    'since' it is CHECK_UNKNOWN. A feed with no data and no stamp stays None."""
    nvd, oval, kev, epss = [], {}, None, None
    held = set()
    for meta in store.iter_meta():
        day = _day(meta)
        if meta.feed == "nvd" or meta.feed.startswith("nvd-"):
            nvd += [day] if day else []
            held.add("nvd")
        elif meta.feed.startswith("oval-"):
            oval[meta.feed[len("oval-"):]] = day
            held.add("oval")
        elif meta.feed == "kev":
            kev = day
            held.add("kev")
        elif meta.feed == "epss":
            epss = day
            held.add("epss")
    kb = {"nvd": max(nvd) if nvd else None, "oval": dict(sorted(oval.items())), "kev": kev,
          "epss": epss}
    checks = store.feed_checks()      # NEXT 470
    if checks is None:
        kb["checked"] = dict.fromkeys(FEED_CHECK_NAMES)
    else:
        since = checks.get(FEED_CHECKS_SINCE) or CHECK_UNKNOWN
        held |= {name for name in FEED_CHECK_NAMES if name not in held and store.feed_has_rows(name)}
        kb["checked"] = {name: checks[name] if checks.get(name) is not None
                         else (since if name in held else None) for name in FEED_CHECK_NAMES}
    na = "not loaded"
    oval_text = ", ".join(f"{k} {v or 'undated'}" for k, v in kb["oval"].items()) or na
    kb["line"] = (f"Knowledge base as of: NVD {kb['nvd'] or na}, OVAL {oval_text}, "
                  f"KEV {kev or na}, EPSS {epss or na}")
    return kb


def vmsa_rows(devices: list[dict], store) -> tuple[list, int]:
    """HYPERVISOR-CHECK-30N step 5c/5e: the VMSA build rows for confirmed ESXi hosts (scanengine.vulnkb.vmsa, likely
    or banner level), and how many table entries were refused at load."""
    from scanengine.vulnkb import vmsa               # noqa: PLC0415 - vmsa reads rules, which reads this module
    table = vmsa.load(vmsa.VMSA_FILE)
    for err in table.errors:                         # for the analyst (engine log), never a client count
        print(f"vulns: vmsa table: {err}", file=sys.stderr)
    return vmsa.match(devices, table, store), len(table.errors)


def merge_vmsa(findings: list, ruled_out: list, rows: list) -> tuple[list, int]:
    """The lookup's rows merged with the vmsa rows, keyed on (device, cve) (review 7d987276 S2, the Q2 rule): a vmsa row
    is dropped when the key is ruled out or a lookup row on it is distro or authenticated; a product-build (likely) vmsa
    row replaces every possible lookup row on the key (banner confidence or a POSSIBLE_STATUSES status) and is dropped
    when the lookup holds a likely row there; a banner vmsa row is added only when no lookup row holds the key. Sorted as
    model.py sorts; and how many vmsa rows were added (each once)."""
    from scanengine.vulnkb.model import POSSIBLE_STATUSES, _sort_key     # noqa: PLC0415

    def possible(f):
        return f.confidence == "banner" or f.status in POSSIBLE_STATUSES

    ruled = {(f.device, f.cve) for f in ruled_out}
    by_key: dict = {}
    for f in findings:
        by_key.setdefault((f.device, f.cve), []).append(f)
    drop, added = set(), []
    for r in rows:
        key = (r.device, r.cve)
        held = by_key.get(key, [])
        if key in ruled or any(f.confidence in ("distro", "authenticated") for f in held):
            continue
        if r.confidence == "product-build":
            if any(not possible(f) for f in held):
                continue                                  # a likely lookup row already holds the key
            drop |= {id(f) for f in held}
        elif held:
            continue
        by_key[key] = [r]                                 # one vmsa row per key, counted once
        added.append(r)
    kept = [f for f in findings if id(f) not in drop]
    return sorted([*kept, *added], key=_sort_key), len(added)


def without_vmsa_ports(not_exact: list[dict], findings: list) -> list[dict]:
    """S1 (the pen's ruling, 30 Nov; hv5e rebase §6): the version_not_exact rows less every (device, port) on tcp that
    carries a vmsa row in the merged findings. A vmsa row is matched from the build the hypervisor read gave, never from
    nmap's version field, so "not matched" beside it would be false (FIX 2 MUST-1's principle). vmsa rows sit on
    vmsa.ESXI_PORT, a tcp port, and carry no proto; a not-exact row with no proto (before NEXT 274b) is read as tcp."""
    held = {(f.device, f.port) for f in findings if f.source == "vmsa"}
    return [r for r in not_exact if not ((r.get("device"), r.get("port")) in held and r.get("proto", "tcp") == "tcp")]


def _vmsa_likely(findings: list) -> int:
    """How many vmsa rows in the merged findings are likely (step 5e: confidence product-build)."""
    return sum(1 for f in findings if f.source == "vmsa" and f.confidence == "product-build")


def vmsa_counts(added: int, refused: int, likely: int = 0) -> dict:
    """The vmsa counts, only when non-zero (a network with no ESXi host shows none); vmsa_likely (step 5e) is how many
    of the added rows are likely; vmsa_refused is in run.COUNTS_NOT_SHOWN."""
    return {k: v for k, v in (("vmsa_rows", added), ("vmsa_likely", likely), ("vmsa_refused", refused)) if v}


def _write(path: Path, findings, ruled_out, kb: dict, not_exact: list[dict]) -> None:
    data = {"knowledge_base": kb,
            "vulns": [f.to_json() for f in findings],
            "ruled_out": [r.to_json() for r in ruled_out],   # both sorted by (device, port, cve)
            "version_not_exact": not_exact}                    # FIX 2, in device then port order
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _set_aside(run_dir: Path, res: VulnsResult) -> VulnsResult:
    """Not done: an earlier lookup's vulns.json becomes vulns.stale.json (kept for the record,
    never loaded), so nothing downstream can read its rows as this run's."""
    current = Path(run_dir) / VULNS_JSON
    if current.exists():
        os.replace(current, Path(run_dir) / STALE_JSON)
        res.reason = f"{res.reason} (an earlier vulns.json was set aside as {STALE_JSON})"
    return res


# the `vuln_totals` keys the vulns stage records as its counts (NEXT 70 a), in this order. Row
# counts only, as the headline counts ("N CVEs matched" = rows): never `cves` (distinct ids),
# which would read as a second, smaller CVE number beside it when one CVE is on many hosts
STAGE_TOTALS = ("matches", "kev", "likely", "possible", "ruled_out")


def run_vulns(run_dir: Path, devices: list[dict], store_path: Path | None = None) -> VulnsResult:
    res = _lookup(run_dir, devices, store_path)
    return res if res.state == "done" else _set_aside(run_dir, res)


def _lookup(run_dir: Path, devices: list[dict], store_path: Path | None) -> VulnsResult:
    path = Path(store_path) if store_path is not None else kb_path()
    if not path.is_file():
        return VulnsResult("skipped", f"no vulnerability knowledge base at {path}: {GET_A_KB}")
    store = None
    try:
        store = VulnStore.open_readonly(path)
        missing = VULNKB_TABLES - store.table_names()
        if missing:
            return VulnsResult("failed", f"{path} is not a vulnerability knowledge base "
                                         f"(no {', '.join(sorted(missing))} table)")
        if not store.has_cves():
            return VulnsResult("skipped", f"the vulnerability knowledge base at {path} holds no "
                                          f"CVEs: {GET_A_KB}")
        services = observed_services(devices)
        findings, ruled_out = analyse_vulns_all(services, store)
        hv_rows, vmsa_refused = vmsa_rows(devices, store)
        findings, vmsa_added = merge_vmsa(findings, ruled_out, hv_rows)
        kb = kb_as_of(store)
        kb = {**kb, **hvwords.slp_kev(store, kb)}       # HYPERVISOR-CHECK-30N 5d: the 427 action's KEV clause
        kb = {**kb, **webkev.kb_part(store, kb, run_dir)}   # NEXT 354: the web-check hits' CVEs against the KEV list
    except sqlite3.Error as exc:
        return VulnsResult("failed", f"{path}: cannot read the vulnerability knowledge base "
                                     f"({exc})")
    finally:
        if store is not None:
            store.close()
    not_exact = without_vmsa_ports(version_not_exact(devices), findings)
    _write(Path(run_dir) / VULNS_JSON, findings, ruled_out, kb, not_exact)
    # NEXT 70 (a): the stage's counts are the headline's own (`vuln_totals`, the one count the
    # report, the console and the feed read), so report §7 and the console's stage table never
    # show a second CVE arithmetic beside it: confirmed + likely matches, `possible` apart, ruled
    # out never in a headline figure. Imported here: report_vulns imports this module.
    from scanengine.report_vulns import vuln_totals
    totals = vuln_totals([f.to_json() for f in findings], devices,
                         [r.to_json() for r in ruled_out])
    counts = {"services": len(services)}
    # NEXT 461: how many header products were matched (one per device, port and disclosed text),
    # so the step's figures are not read as "nmap named this many" and a product filed under two
    # NVD vendor names is not counted twice. Only when non-zero, like the web stage's
    # httpx_rows_dropped: a run with no header row keeps the counts it always had.
    header_count = len({(s.device, s.port, s.disclosed_as)
                        for s in services if s.disclosed_in == DISCLOSED_IN})
    if header_count:
        counts["services_from_headers"] = header_count
    counts.update({
        "services_without_product": ports_without_product(devices),
        "versions_not_exact": len(not_exact),
        **{k: totals[k] for k in STAGE_TOTALS}, **vmsa_counts(vmsa_added, vmsa_refused,
                                                              likely=_vmsa_likely(findings))})
    return VulnsResult("done", counts=counts)


def _load(run_dir: Path):
    """vulns.json as parsed JSON, None for one this run never wrote, UNREADABLE for one it wrote
    and this reader cannot parse — the same three answers app/rundata.py keeps apart."""
    try:
        text = (Path(run_dir) / VULNS_JSON).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, ValueError):        # a folder, a file we may not read, bytes that are not UTF-8
        return UNREADABLE
    try:
        return json.loads(text)
    except ValueError:                   # a half-written, truncated or hand-edited file
        return UNREADABLE


def load_vulns(run_dir: Path) -> "list[dict] | _Unreadable | None":
    """vulns.json's rows, None when the run has none (step skipped, failed or never run), or
    `UNREADABLE` when the run wrote the file and it cannot be parsed: "no CVEs" and "we could not
    read the CVEs" are two facts, and a run folder can hold either (audit item 13). A file that
    parses but is not a list of rows is no rows, not an unreadable one. vulns.stale.json is never
    read."""
    data = _load(run_dir)
    if data is UNREADABLE:
        return UNREADABLE
    rows = data.get("vulns") if isinstance(data, dict) else data
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def load_ruled_out(run_dir: Path) -> list[dict] | None:
    """vulns.json's `ruled_out` rows: the CVEs the distro's own data rules out for the build the
    banner shows, each with the release and the fixed version that decided it. A row of that kind
    is never a finding, never a rule input and never a risk total — nothing but the reader that
    wants the whole lookup attaches it. None when there is no vulns.json, when it cannot be read
    or when it has no such key (a run written before the key existed): "not recorded", which is
    not "nothing was ruled out". An empty list is the run that ruled nothing out."""
    data = _load(run_dir)
    if not isinstance(data, dict):          # absent, UNREADABLE, or the earliest bare-array form
        return None
    rows = data.get("ruled_out")
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def load_version_not_exact(run_dir: Path) -> list[dict] | None:
    """vulns.json's `version_not_exact` rows (FIX 2): {device, port, proto, version} (no proto before NEXT 274b) for each port whose version named no one version,
    so it was not matched. None when there is no vulns.json, it cannot be read, or it has no such key (a run written before
    the key existed: not recorded); an empty list is a run where every version was exact."""
    data = _load(run_dir)
    if not isinstance(data, dict):
        return None
    rows = data.get("version_not_exact")
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def load_kb_as_of(run_dir: Path) -> dict | None:
    """The KB's feed dates as this run recorded them; None for a run that wrote no vulns.json and
    for one it wrote that this reader cannot parse — either way it has said nothing about the KB."""
    data = _load(run_dir)
    kb = data.get("knowledge_base") if isinstance(data, dict) else None
    return kb if isinstance(kb, dict) else None


def attach(devices: list[dict], rows: list[dict] | None) -> None:
    """Each device's vulns.json rows as device["vulns"] (the vuln_* rule conditions read them).
    No vulns.json, or one that cannot be read: no key at all, so a rule cannot read "looked up,
    nothing found" into a lookup that either never happened or could not be read."""
    if rows is None or rows is UNREADABLE:
        return
    keep = ("port", "cve", "cvss", "kev", "epss", "confidence", "status", "source")
    by_device: dict[str, list[dict]] = {}
    for r in rows:
        by_device.setdefault(r.get("device"), []).append({k: r.get(k) for k in keep})
    for d in devices:
        # NEXT 401: a device merged after build (samehost) keeps its lower address as the id; a row an older vulns step
        # keyed by the other address is still its own
        d["vulns"] = [r for key in dict.fromkeys([d["id"], *(d.get("ips") or [])]) for r in by_device.get(key, [])]
