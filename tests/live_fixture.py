"""The stage files of a live run, as the engine's stages write them, for the P2b live-feed tests.

`stage_files(n)` gives, per stage, the files that stage leaves in the run folder: discover's
`hosts.json`, ports' `ports.json`, versions' `versions.json`, the vulns step's `vulns.json`, then
analyse's `inventory.json` (made by the engine's own `inventory.build` over the files before it),
`findings.json` and `diff.json`. Up to 254 devices on documentation addresses (192.0.2.1-255
without ui_fixture's denied 192.0.2.39), MACs from the IANA documentation block 00:00:5e:00:53:xx;
ui_fixture.FRAGILE_ID is among them from 200 devices on, and gets no version probe, as the engine
does. Synthetic data only: no real scan, no network.
"""
import json
import tempfile
from pathlib import Path

import ui_fixture
from scanengine import inventory

ORDER = ("discover", "ports", "versions", "vulns", "analyse")
DENIED = "192.0.2.39"                    # ui_fixture.make_site's scope.deny


def addresses(n: int) -> list[str]:
    out = [f"192.0.2.{i}" for i in range(1, 256) if f"192.0.2.{i}" != DENIED]
    assert n <= len(out), n
    return out[:n]


def stage_files(n: int, scope) -> dict[str, dict[str, object]]:
    """stage -> {file name: JSON body} for a run over `n` devices, judged by `scope` (the site's)."""
    ips = addresses(n)
    hosts = [{"ip": ip, "mac": f"00:00:5e:00:53:{int(ip.rsplit('.', 1)[1]):02x}", "seen_by": "tcp+arp"}
             for ip in ips]
    ports = {ip: [{"port": 22, "proto": "tcp"}, {"port": 443, "proto": "tcp"}] for ip in ips}
    versions = {ip: {"ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH",
                                "version": "9.6", "cpes": []},
                               {"port": 443, "proto": "tcp", "service": "https", "product": "nginx",
                                "version": "1.24.0", "cpes": []}], "hostscripts": {}}
                for ip in ips if not scope.is_fragile(ip)}
    vulns = {"knowledge_base": {"line": "synthetic knowledge base"}, "vulns": [], "ruled_out": []}
    files = {"discover": {"hosts.json": hosts}, "ports": {"ports.json": ports},
             "versions": {"versions.json": versions}, "vulns": {"vulns.json": vulns}}
    with tempfile.TemporaryDirectory() as scratch:       # analyse's inventory, from the files before it
        for stage in ("discover", "ports", "versions"):
            for name, body in files[stage].items():
                (Path(scratch) / name).write_text(json.dumps(body))
        devices = inventory.build(Path(scratch), {}, scope)
    files["analyse"] = {"inventory.json": devices, "findings.json": {"findings": []},
                        "diff.json": {"previous": None}}
    return files


def stopped_files(n: int, scope, stopped_in: str, read: int) -> dict[str, dict[str, object]]:
    """The `<stage>-stopped` files of a Stop during `stopped_in` (ports or versions) after it had
    `read` devices: that stage's file holds those devices only, and analyse's inventory is built from
    the stages before it plus that part (tests/fake_engine.py lands these after a Stop, NEXT 254)."""
    if stopped_in not in ("ports", "versions"):
        raise ValueError(f"a stop is modelled in ports or versions, not {stopped_in!r}")
    files = stage_files(n, scope)
    name = f"{stopped_in}.json"
    body = files[stopped_in][name]
    part = {ip: body[ip] for ip in list(body)[:read]}
    with tempfile.TemporaryDirectory() as scratch:
        for stage in ORDER[:ORDER.index(stopped_in)]:
            for fname, fbody in files[stage].items():
                (Path(scratch) / fname).write_text(json.dumps(fbody))
        (Path(scratch) / name).write_text(json.dumps(part))
        devices = inventory.build(Path(scratch), {}, scope)
    return {f"{stopped_in}-stopped": {name: part}, "analyse-stopped": {"inventory.json": devices}}


def write_stage_dirs(root: Path, n: int, scope, *, stopped_in: str | None = None, read: int = 0) -> Path:
    """`<root>/<stage>/<file>` for tests/fake_engine.py's FAKE_STAGE_FILES; returns `root`. With
    `stopped_in`, also the `<stage>-stopped` folders of a Stop there after `read` devices."""
    dirs = stage_files(n, scope)
    if stopped_in is not None:
        dirs |= stopped_files(n, scope, stopped_in, read)
    for stage, bodies in dirs.items():
        (root / stage).mkdir(parents=True, exist_ok=True)
        for name, body in bodies.items():
            (root / stage / name).write_text(json.dumps(body, indent=1))
    return root


def site_scope(root: Path):
    return ui_fixture.make_site(root).scope()
