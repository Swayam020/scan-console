"""The vulns step: look this run's services up in the local vulnerability KB -> vulns.json.

Runs after the scan stages and before analyse (pipeline), and again on `scan rebuild` / `scan
import-harness`. Local and deterministic: no network, no SIEM (works with `siem: none`); the KB is
opened read-only. A missing or empty KB skips the step with a note that says how to get one; a
file that is not a KB fails the step with the reason. Neither ever stops the run.

The services are the inventory's port records (inventory.build): the nmap product string as the
banner, nmap's CPEs and version. Matching, confidence and the KEV/EPSS join are
scanengine.vulnkb.model.analyse_vulns; nothing is decided here.
"""
import json
import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from scanengine.vulnkb.model import analyse_vulns, write_vulns_json
from scanengine.vulnkb.observe import ObservedService
from scanengine.vulnkb.store import VulnStore
from scanengine.vulnkb.update import VULNKB_TABLES, default_store_path

VULNS_JSON = "vulns.json"
KB_ENV = "SCAN_VULNKB"          # a KB somewhere else than ~/.local/share/scan-console/
GET_A_KB = "run `scan update-kb` (online) or `scan import-kb` (offline bundle) first"


@dataclass
class VulnsResult:
    state: str                   # done | skipped | failed
    reason: str | None = None
    counts: dict = field(default_factory=dict)


def kb_path() -> Path:
    env = os.environ.get(KB_ENV)
    return Path(env) if env else default_store_path()


def observed_services(devices: list[dict]) -> list[ObservedService]:
    """One per port that has a product string or a CPE to match; in device, then port order."""
    out = []
    for d in devices:
        for p in d.get("ports") or []:
            product = p.get("product") or ""
            cpes = tuple(c for c in p.get("cpes") or [] if isinstance(c, str) and c)
            if not product and not cpes:
                continue
            out.append(ObservedService(device=d["id"], port=p.get("port"), banner=product,
                                       cpe=None, cpes=cpes, version=p.get("version") or None,
                                       service=p.get("service") or None))
    return out


def run_vulns(run_dir: Path, devices: list[dict], store_path: Path | None = None) -> VulnsResult:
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
        findings = analyse_vulns(services, store)
    except sqlite3.Error as exc:
        return VulnsResult("failed", f"{path}: cannot read the vulnerability knowledge base "
                                     f"({exc})")
    finally:
        if store is not None:
            store.close()
    write_vulns_json(findings, Path(run_dir) / VULNS_JSON)
    return VulnsResult("done", counts={
        "services": len(services), "cves": len(findings),
        "kev": sum(1 for f in findings if f.kev),
        "distro": sum(1 for f in findings if f.confidence == "distro"),
        "banner": sum(1 for f in findings if f.confidence == "banner")})


def load_vulns(run_dir: Path) -> list[dict] | None:
    """vulns.json's rows, or None when the run has none (step skipped, failed or never run)."""
    try:
        rows = json.loads((Path(run_dir) / VULNS_JSON).read_text())
    except (OSError, ValueError):
        return None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def attach(devices: list[dict], rows: list[dict] | None) -> None:
    """Each device's vulns.json rows as device["vulns"] (the vuln_* rule conditions read them).
    No vulns.json: no key at all, so a rule cannot read "looked up, nothing found" into it."""
    if rows is None:
        return
    keep = ("port", "cve", "cvss", "kev", "epss", "confidence", "status", "source")
    by_device: dict[str, list[dict]] = {}
    for r in rows:
        by_device.setdefault(r.get("device"), []).append({k: r.get(k) for k in keep})
    for d in devices:
        d["vulns"] = by_device.get(d["id"], [])
