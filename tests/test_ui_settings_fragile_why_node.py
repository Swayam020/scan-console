"""Swayam 29 Nov (real scan, Settings "Devices we never probe": "how did we conclude? did we type these IPs?"): each device says
why it is never probed and what it looks like, from the signature the scanner matched, in plain words with the engine's own
facts; a line says the scanner found them itself (only when the reasons say so). No change to what is probed. Made-up values."""
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

REPO = Path(__file__).resolve().parents[1]
MODEL = REPO / "app" / "static" / "ui" / "model.js"
ST = REPO / "app" / "static" / "ui" / "pages" / "settings.js"


def _why(cases):
    js = ("globalThis.document = { querySelector: () => null };"          # model.js reads one meta tag at load
          f"import('{MODEL.as_uri()}').then((m) => console.log(JSON.stringify("
          f"{json.dumps(cases)}.map(([s, w]) => m.fragileWhy(s, w)))));")
    path, env = NODE
    out = subprocess.run([path, "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@needs_node
def test_every_built_in_signature_has_a_type_and_a_reason():
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    ids = [f["id"] for f in yaml.safe_load((REPO / "config" / "rules.yml").read_text())["fragile"]]
    got = _why([[i, ""] for i in ids])
    for i, g in zip(ids, got):
        assert g and g["type"] and g["why"] and g["why"][0].isupper(), (i, g)


@needs_node
def test_the_engines_facts_in_plain_words():
    got = _why([["camera-ports", "TCP 554 open"], ["network-bgp", "TCP 179 open"], ["hypervisor-esxi-auth", "TCP 902 + 443 open"],
                ["network-maker", "on the local network; network card maker 'Example Networks'; no TCP 135, 3389 open"],
                ["zz-local-rule", "x"], [None, "x"], ["camera-ports", None]])
    assert got[0] == {"type": "Camera or recorder", "why": "Camera video port open (TCP 554)"}
    assert got[1] == {"type": "Router", "why": "Routing port open, BGP (TCP 179)"}
    assert got[2] == {"type": "Hypervisor host", "why": "VMware ESXi ports open (TCP 902 + 443)"}
    assert got[3] == {"type": "Firewall, switch, router or Wi-Fi", "why": "Network equipment maker (Example Networks)"}   # never "no TCP 135"
    assert got[4] is None and got[5] is None                     # a site's own rule keeps the caller's words
    assert got[6] == {"type": "Camera or recorder", "why": "Camera video port open"}


def test_settings_says_why_only_from_the_scanners_map_and_never_calls_a_find_the_sites():
    s = ST.read_text()
    assert "sc.fragile_why && typeof sc.fragile_why === 'object' && !Array.isArray(sc.fragile_why)" in s
    assert "ctx.model.fragileWhy(sigs[ip], whys[ip]) || { type: null, why: 'Judged fragile by the scanner' }" in s
    assert "const why = !whys ? '' : f ?" in s and "On the site\\'s fragile list" in s      # no map: no reason; no entry: the site's
    assert "${esc((f && f.type) || roleLabel(v))}" in s                                      # the type from the signature, else its own
    assert "Nobody typed these in: the scanner found" in s and "the rest are on the site's fragile list" in s
    assert "no version, web, TLS, SMB or SSH probe" in s                                    # report.py NOT_PROBED, nothing promised beyond
