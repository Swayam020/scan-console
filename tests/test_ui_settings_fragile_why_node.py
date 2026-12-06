"""Swayam 29 Nov (real scan, Settings "Devices we never probe": "how did we conclude? did we type these IPs?"): each device says
why it is never probed and what it looks like, from the signature the scanner matched, in plain words with the engine's own
facts; a line says the scanner found them itself (only when the reasons say so). No change to what is probed. Made-up values."""
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

REPO = Path(__file__).resolve().parents[1]
MODEL = REPO / "app" / "static" / "ui" / "model.js"
ST = REPO / "app" / "static" / "ui" / "pages" / "settings.js"


def _why(cases):
    js = ("globalThis.document = { querySelector: () => null };"          # model.js reads one meta tag at load
          f"import('{MODEL.as_uri()}').then((m) => console.log(JSON.stringify("
          f"{json.dumps(cases)}.map(([s, w]) => m.fragileWhy(s, w)))));")
    path, env = NODE
    out = subprocess.run([path, "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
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
                ["network-maker", "on the local network; network card maker 'Example Networks'; no confirmed TCP 135, 3389 open"],
                ["zz-local-rule", "x"], [None, "x"], ["camera-ports", None]])
    f = False
    assert got[0] == {"type": "Likely camera or recorder", "why": "Camera video port open (TCP 554)", "fallback": f}
    assert got[1] == {"type": "Likely router", "why": "Routing port open, BGP (TCP 179)", "fallback": f}
    assert got[2] == {"type": "Likely hypervisor host", "why": "VMware ESXi ports open (TCP 902 + 443)", "fallback": f}
    assert got[3] == {"type": "Likely firewall, switch, router or Wi-Fi", "why": "Network equipment maker (Example Networks)", "fallback": f}
    assert got[4] is None and got[5] is None                     # a site's own rule keeps the caller's words
    assert got[6] == {"type": "Likely camera or recorder", "why": "Camera video port open", "fallback": f}


@needs_node
def test_review_3109a2d2_maker_words_unconfirmed_ports_and_the_failed_check():
    got = _why([["embedded-unknown-maker", "on the local network; only TCP 80 confirmed open; network card maker 'Acme' is not a known PC or server maker"],
                ["camera-ports", "TCP 554 open (an unconfirmed port counts)"],
                ["classification-failed", "x"], ["ports-fallback", "x"]])
    assert got[0]["why"] == "Only basic service ports, not a known PC or server maker"          # MUST 1: never "(Acme)"
    assert got[1]["why"] == "Camera video port open (TCP 554; a port not confirmed)"             # NIT 6
    assert got[2] == {"type": None, "why": "Left alone to be safe: the check that judges devices could not run", "fallback": True}
    assert got[3]["fallback"] is True and got[3]["type"] is None


def test_settings_says_why_only_from_the_scanners_map_and_never_calls_a_find_the_sites():
    s = ST.read_text()
    assert "sc.fragile_why && typeof sc.fragile_why === 'object' && !Array.isArray(sc.fragile_why)" in s
    assert "const reasonOf = whys ? ctx.model.fragileReasons(sc) : () => null;" in s and "return r && !r.site ? r : null;" in s
    assert "fragileWhy(sigs[ip], whys[ip]) || { type: null, why: 'Judged fragile by the scanner', fallback: false }" in MODEL.read_text()
    assert "const why = !whys ? '' : f ?" in s and "On the site\\'s fragile list" in s      # no map: no reason; no entry: the site's
    assert "${esc((f && f.type) || roleLabel(v))}" in s                                      # the type from the signature, else its own
    assert "Nobody typed these in: the scanner marked" in s and "the rest are on the site's fragile list" in s
    assert "no version, web, TLS, SMB or SSH probe" in s                                    # report.py NOT_PROBED, nothing promised beyond


SETTINGS_HARNESS = r"""
globalThis.document = { querySelector: () => null, createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const [model, page] = await Promise.all([import(process.argv[2]), import(process.argv[3])]);
const out = [];
for (const c of JSON.parse(process.argv[4])) {
  const devs = c.devs.map((ip) => ({ id: ip, ip, fragile: true, record: { ips: [ip] }, role: 'linux-server' }));
  const feed = { meta: { scope: c.scope, engagement: {} }, state: { phase: { live: false }, stages: [] }, devices: () => devs, on: () => () => {} };
  const ctx = { lan: false, model: { ...model, networksOf: () => [], totals: () => ({ devices: devs.length }) },
    ui: { esc: model.esc, svgIcon: () => '', fmt: String, nameOf: (v) => v.ip, roleLabel: () => 'Linux server', fmtWindow: () => '' } };
  const host = { innerHTML: '', addEventListener() {}, removeEventListener() {} };
  const p = page.mount(host, feed, ctx);
  const sec = host.innerHTML.slice(host.innerHTML.indexOf('Devices we never probe'), host.innerHTML.indexOf('Who approved it'));
  out.push({ rows: [...sec.matchAll(/<div class="st-fr">([\s\S]*?)<\/div><span class="chip frag"[^>]*>([^<]*)<\/span><\/div>/g)].map((m) => [(/class="st-why steel"[^>]*>([^<]*)</.exec(m[1]) || [, ''])[1].replace(/&#39;/g, "'"), m[2]]),
    locks: [...sec.matchAll(/class="st-lock" title="([^"]*)"/g)].map((m) => m[1].replace(/&#39;/g, "'")),
    lead: [...sec.matchAll(/<p class="st-lead">([^<]*)<\/p>/g)].map((m) => m[1].replace(/&#39;/g, "'")) });
  p.destroy();
}
console.log(JSON.stringify(out));
"""


def _settings(cases, tmp_path):
    h = tmp_path / "h.mjs"
    h.write_text(SETTINGS_HARNESS)
    path, env = NODE
    out = subprocess.run([path, str(h), MODEL.as_uri(), ST.as_uri(), json.dumps(cases)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@needs_node
def test_settings_rows_the_sites_own_list_wins_a_failed_check_is_said_apart_and_no_map_says_nothing(tmp_path):
    """review 3109a2d2: MUST 2 (a host marked because the check could not run is never "judged from its ports"), SHOULD 3 (an
    address on the site's own list is the site's, even when the classifier also matched it: report.py fragile_reason)."""
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    A, B, C = "192.0.2.10", "192.0.2.20", "192.0.2.30"
    cam = {"signature": "camera-ports", "why": "TCP 554 open"}
    got = _settings([
        {"devs": [A, B], "scope": {"fragile": [f"{A}/32", f"{B}/32"], "fragile_why": {A: cam["why"], B: "TCP 179 open"},
                                   "fragile_sig": {A: "camera-ports", B: "network-bgp"}}},
        # B is on the site's list (a /24) AND matched by the classifier; C only on the site's list
        {"devs": [A, B, C], "scope": {"fragile": ["192.0.2.16/28", "192.0.2.30/32", f"{A}/32", f"{B}/32"],
                                      "fragile_why": {A: "TCP 554 open", B: "TCP 179 open"}, "fragile_sig": {A: "camera-ports", B: "network-bgp"}}},
        {"devs": [A, B], "scope": {"fragile": [f"{A}/32", f"{B}/32"], "fragile_why": {A: "TCP 554 open", B: "the check could not run"},
                                   "fragile_sig": {A: "camera-ports", B: "classification-failed"}}},
        {"devs": [A], "scope": {"fragile": [f"{A}/32"]}},                                    # no map (the LAN view)
    ], tmp_path)
    assert got[0]["rows"] == [["Camera video port open (TCP 554)", "Likely camera or recorder"], ["Routing port open, BGP (TCP 179)", "Likely router"]]
    assert got[0]["lead"] == ["Nobody typed these in: the scanner marked all 2 itself, from open ports, ping replies and network card makers. "
                              "It lists their open ports, then sends them no version, web, TLS, SMB or SSH probe, the probes that can make such devices fail."]
    assert got[1]["rows"][1:] == [["On the site's fragile list", "Linux server"], ["On the site's fragile list", "Linux server"]]
    assert got[1]["locks"][1:] == ["On the site's fragile list.", "On the site's fragile list."]
    assert got[1]["lead"][0].startswith("The scanner marked 1 of these itself") and "the rest are on the site's fragile list" in got[1]["lead"][0]
    assert got[2]["rows"][1] == ["Left alone to be safe: the check that judges devices could not run", "Linux server"]
    assert "; 1 only because its check could not finish, so it is left alone to be safe." in got[2]["lead"][0]
    assert got[3]["rows"] == [["", "Linux server"]] and got[3]["lead"] == [] and got[3]["locks"] == ["Added by the scanner. It cannot be removed."]


@needs_node
def test_all_failed_check_headline_says_it_plainly(tmp_path):
    """review 3af63acb NIT 1 (pen: fold into the plain-words pass): every scanner find marked only because its check could not run."""
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    A, B = "192.0.2.10", "192.0.2.20"
    got = _settings([{"devs": [A, B], "scope": {"fragile": [f"{A}/32", f"{B}/32"], "fragile_why": {A: "x", B: "y"},
                                               "fragile_sig": {A: "classification-failed", B: "ports-fallback"}}},
                     {"devs": [A], "scope": {"fragile": [f"{A}/32"], "fragile_why": {A: "x"}, "fragile_sig": {A: "classification-failed"}}}], tmp_path)
    assert got[0]["lead"][0].startswith("Nobody typed these in: the scanner's check could not finish, so it left all 2 alone to be safe."), got[0]["lead"]
    assert got[1]["lead"][0].startswith("Nobody typed these in: the scanner's check could not finish, so it left this device alone to be safe."), got[1]["lead"]


@needs_node
def test_fragile_reasons_follow_report_fragile_reason():
    """review c82b5eaf SHOULD 3: neither list explains a device -> null (report.py: None), never a site-list claim; a real
    signature on any address beats a fallback on an earlier one; the site's own range wins."""
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    A, B, C = "192.0.2.10", "192.0.2.20", "192.0.2.36"
    scope = {"fragile": [f"{A}/32", f"{B}/32", "192.0.2.32/29"], "fragile_why": {A: "the check could not run", B: "TCP 554 open"},
             "fragile_sig": {A: "classification-failed", B: "camera-ports"}}
    devs = [{"ip": A, "record": {"ips": [A, B]}}, {"ip": "192.0.2.99", "record": {"ips": []}}, {"ip": C, "record": {"ips": [C]}},
            {"ip": A, "record": {"ips": [A]}}]
    js = ("globalThis.document = { querySelector: () => null };"
          f"import('{MODEL.as_uri()}').then((m) => {{ const f = m.fragileReasons({json.dumps(scope)});"
          f"console.log(JSON.stringify({json.dumps(devs)}.map(f))); }});")
    path, env = NODE
    out = subprocess.run([path, "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert out.returncode == 0, out.stderr
    merged, unknown, site, failed = json.loads(out.stdout)
    assert merged["raw"] == "TCP 554 open" and merged["fallback"] is False
    assert unknown is None
    assert site == {"site": True}
    assert failed["fallback"] is True


@needs_node
def test_next511_old_and_new_engine_text_read_the_same():
    """NEXT 511 (pen condition 2): the engine's new wording (each fact once) and the old wording it
    replaces parse to the same plain words. model.js is unchanged: the fact regexes still match."""
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    pairs = [
        # network-maker: old jargon vs the plain port-check fact NEXT 511 renders
        (["network-maker", "on the local network; network card maker 'Example Networks'; no confirmed TCP 135, 3389 open"],
         ["network-maker", "on the local network; network card maker 'Example Networks'; "
                          "the port check did not confirm TCP 135, 3389 open"]),
        # embedded-unknown-maker: the repeated port is dropped in the new engine text
        (["embedded-unknown-maker", "on the local network; only TCP 80 confirmed open; TCP 80 open; "
                                    "network card maker 'Acme' is not a known PC or server maker"],
         ["embedded-unknown-maker", "on the local network; only TCP 80 confirmed open; "
                                    "network card maker 'Acme' is not a known PC or server maker"]),
        # network-bgp: the port fact plus the unconfirmed suffix
        (["network-bgp", "TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open (an unconfirmed port counts)"],
         ["network-bgp", "TCP 179 open; the port check did not confirm TCP 6443, 10250, 2379, 2380 open "
                         "(an unconfirmed port counts)"]),
    ]
    for old, new in pairs:
        assert _why([old])[0] == _why([new])[0]
    # and the old text still gives the words it always did
    assert _why([pairs[0][0]])[0] == {"type": "Likely firewall, switch, router or Wi-Fi",
                                      "why": "Network equipment maker (Example Networks)", "fallback": False}
    assert _why([pairs[1][0]])[0]["why"] == "Only basic service ports, not a known PC or server maker"
    assert _why([pairs[2][0]])[0]["why"] == "Routing port open, BGP (TCP 179; a port not confirmed)"
