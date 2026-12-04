"""UI polish item 4, the console-side findings (ui-3's sweep, findings.md #21 #8 #16, 28 Nov): what the feed
carries for them, the analyst view only where a field is new. Planted runs (tests/ui_fixture.py), RFC 5737
addresses and synthetic words only."""
from __future__ import annotations

import json
from pathlib import Path

import ui_fixture
from app.feedview import lan_view
from scanengine import acktext
from node_timeout import NODE_TIMEOUT
from test_feedview import _snap

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"
FRAG = ui_fixture.FRAGILE_ID


def _edit(path: Path, fn) -> None:
    data = json.loads(path.read_text())
    fn(data)
    path.write_text(json.dumps(data))


def _ports_patch(snap, did):
    return [e["patch"]["ports"] for e in snap["events"]
            if e["type"] == "update" and e["id"] == did and e["what"] == "ports"]


def _fragile_ports(inv):
    for d in inv:
        if d["id"] == FRAG:
            d["ports"] = [{"port": 554, "proto": "tcp", "service": "rtsp", "product": "zz-never-probed",
                           "version": "9.9", "cpes": []},
                          {"port": 8000, "proto": "tcp", "service": "", "product": "", "version": "", "cpes": []}]


# --- #21: a fragile device's port names --------------------------------------------------------------

def _listed(run_dir, rows):
    (run_dir / "ports.json").write_text(json.dumps(rows))


def test_21_a_fragile_device_ports_carry_the_port_name_only(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "inventory.json", _fragile_ports)
    _listed(run_dir, {FRAG: [{"port": 554, "proto": "tcp", "service": "rtsp"}, {"port": 8000, "proto": "tcp", "service": ""}]})
    snap = _snap(tmp_path, run_dir)
    assert _ports_patch(snap, FRAG) == [[{"port": 554, "proto": "tcp", "service": "rtsp"},
                                         {"port": 8000, "proto": "tcp"}]]
    # never a product or version for a fragile host (it got no version probe), and still no services patch
    assert not [e for e in snap["events"] if e["type"] == "update" and e["id"] == FRAG and e["what"] == "services"]
    lan = lan_view(_snap(tmp_path, run_dir, lan=True))
    assert _ports_patch(lan, FRAG) == [[{"port": 554, "proto": "tcp", "service": "rtsp"},
                                        {"port": 8000, "proto": "tcp"}]]


def test_21_a_merged_device_never_shows_its_probed_address_names(tmp_path):
    # review 44de95f1 MUST 1: FRAG (on the site's fragile list) and a second address with its MAC that was not fragile: the
    # inventory's names for the merged device came from the second address's version probe. Only the port listing's names show
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    def merged(inv):
        for d in inv:
            if d["id"] == FRAG:
                d["ips"] = [FRAG, "192.0.2.201"]
                d["ports"] = [{"port": 8080, "proto": "tcp", "service": "zz-probed-name", "product": "", "version": ""},
                              {"port": 9100, "proto": "tcp", "service": "zz-probed-only", "product": "", "version": ""}]
    _edit(run_dir / "inventory.json", merged)
    _listed(run_dir, {FRAG: [{"port": 8080, "proto": "tcp", "service": "http-proxy"}],
                      "192.0.2.201": [{"port": 9100, "proto": "tcp", "service": "jetdirect"}]})
    assert _ports_patch(_snap(tmp_path, run_dir), FRAG) == [[{"port": 8080, "proto": "tcp", "service": "http-proxy"},
                                                             {"port": 9100, "proto": "tcp", "service": "jetdirect"}]]
    (run_dir / "ports.json").unlink()                                   # no listing to read: no names (fail closed)
    assert _ports_patch(_snap(tmp_path, run_dir), FRAG) == [[{"port": 8080, "proto": "tcp"}, {"port": 9100, "proto": "tcp"}]]


def test_21_a_probed_device_ports_patch_is_unchanged(tmp_path):
    snap = _snap(tmp_path, ui_fixture.plant(tmp_path, "full")[0])
    probed = [p for e in snap["events"] if e["type"] == "update" and e["what"] == "ports" and e["id"] != FRAG
              for p in e["patch"]["ports"]]
    assert probed and all(set(p) == {"port", "proto"} for p in probed)   # its names come with the versions stage


# --- #8: why the scanner judged a device fragile -------------------------------------------------------

def test_8_the_scope_carries_each_auto_fragile_why(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "run.json", lambda r: r.update(auto_fragile={
        "192.0.2.250": {"signature": "zz-sig", "why": "TCP 554 open"},
        "192.0.2.251": {"signature": "zz-sig"},                       # no why: not carried
        "192.0.2.252": {"signature": "zz-sig", "why": 5},             # not a string: not carried
        "192.0.2.253": "zz-not-a-record"}))
    scope = _snap(tmp_path, run_dir)["scope"]
    assert scope["fragile_why"] is None              # review 44de95f1 SHOULD 1: one entry without a reason, no map at all
    assert "192.0.2.250/32" in scope["fragile"] and "192.0.2.253/32" in scope["fragile"]   # the list is as before
    _edit(run_dir / "run.json", lambda r: r.update(auto_fragile={
        "192.0.2.250": {"signature": "zz-sig", "why": "TCP 554 open"}, "192.0.2.251": {"signature": "zz-sig", "why": "zz-maker"}}))
    scope = _snap(tmp_path, run_dir)["scope"]
    assert scope["fragile_why"] == {"192.0.2.250": "TCP 554 open", "192.0.2.251": "zz-maker"}
    assert scope["fragile_sig"] == {"192.0.2.250": "zz-sig", "192.0.2.251": "zz-sig"}       # sweep 2 #25: beside the whys
    _edit(run_dir / "run.json", lambda r: r.update(auto_fragile=["zz-not-a-dict"]))
    assert _snap(tmp_path, run_dir)["scope"]["fragile_why"] is None
    assert _snap(tmp_path, run_dir)["scope"]["fragile_sig"] is None
    lan = lan_view(_snap(tmp_path, run_dir, lan=True))
    assert "fragile_why" not in lan["scope"] and "fragile_sig" not in lan["scope"]   # the client view gets nothing new


def test_8_next511_the_feed_carries_the_plain_reason_not_the_raw_rule_text(tmp_path):
    """NEXT 511 r1 must-fix 2: the console map (scope.fragile_why, shown by frame.js:465 and
    settings.js:81) must carry the renderer's plain words. Reverting feedview.py to r.get("why")
    fails here: the raw D9 repeat and the stacked suffix would come back."""
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "run.json", lambda r: r.update(auto_fragile={
        "192.0.2.250": {"signature": "embedded-unknown-maker",
                        "why": "on the local network; only TCP 80 confirmed open; TCP 80 open; "
                               "network card maker 'Acme' is not a known PC or server maker"},
        "192.0.2.251": {"signature": "network-bgp",
                        "why": "TCP 179 open; no confirmed TCP 6443, 10250, 2379, 2380 open "
                               "(an unconfirmed port counts) "
                               "(judged without the extra-call ports 6443)"}}))
    scope = _snap(tmp_path, run_dir)["scope"]
    assert scope["fragile_why"] == {
        "192.0.2.250": "on the local network; only TCP 80 confirmed open; "
                       "network card maker 'Acme' is not a known PC or server maker",
        "192.0.2.251": "TCP 179 open; the port check did not confirm TCP 6443, 10250, 2379, 2380 "
                       "open (an unconfirmed port counts) "
                       "(judged without the extra-call ports 6443)"}
    assert scope["fragile_sig"] == {"192.0.2.250": "embedded-unknown-maker",
                                    "192.0.2.251": "network-bgp"}
    lan = lan_view(_snap(tmp_path, run_dir, lan=True))
    assert "fragile_why" not in lan["scope"] and "fragile_sig" not in lan["scope"]
    # minor 4: a fallback's why is the check's own failure text, not rule text; it stays verbatim
    _edit(run_dir / "run.json", lambda r: r.update(auto_fragile={
        "192.0.2.250": {"signature": "classification-failed",
                        "why": "classification failed: AutoFragileError: no OUI table, "
                               "and on-link hosts exist"}}))
    scope = _snap(tmp_path, run_dir)["scope"]
    assert scope["fragile_why"] == {
        "192.0.2.250": "classification failed: AutoFragileError: no OUI table, "
                       "and on-link hosts exist"}


def test_8_no_record_no_why(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "run.json", lambda r: r.pop("auto_fragile", None))
    assert _snap(tmp_path, run_dir)["scope"]["fragile_why"] == {}
    assert _snap(tmp_path, run_dir)["scope"]["fragile_sig"] == {}


def test_25_the_signatures_are_sent_only_when_every_entry_names_one(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "run.json", lambda r: r.update(auto_fragile={
        "192.0.2.250": {"signature": "camera-ports", "why": "TCP 554 open"}, "192.0.2.251": {"signature": " ", "why": "zz-maker"}}))
    scope = _snap(tmp_path, run_dir)["scope"]
    assert scope["fragile_why"] == {"192.0.2.250": "TCP 554 open", "192.0.2.251": "zz-maker"} and scope["fragile_sig"] is None


# --- #16: a free run's D-24a authorisation --------------------------------------------------------------

ACK = {"id": "ack-0123456789ab", "checksum": "zz", "cidr": "192.0.2.0/24", "gateway_mac": None,
       "no_gateway_reason": "zz-no-gateway", "by_user": "zz-user", "on_host": "zz-host",
       "at": "2026-11-20T09:00:00+05:30"}


def _free(r, scanned="192.0.2.0/24"):
    r.pop("engagement", None)
    r["authorisation"] = ACK
    r["ranges"] = [scanned]


def test_16_a_free_run_carries_the_one_authorisation_sentence(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    _edit(run_dir / "run.json", _free)
    snap = _snap(tmp_path, run_dir)
    assert snap["engagement"] is None
    assert snap["authorisation"] == {"sentence": acktext.sentence(ACK), "free_run_hours": 8, "free_run_hours_recorded": False, "cidr": "192.0.2.0/24",
                                     "acknowledged": "192.0.2.0/24"}
    _edit(run_dir / "run.json", lambda r: _free(r, scanned="192.0.2.128/25"))      # a narrower allow range inside the entry
    assert _snap(tmp_path, run_dir)["authorisation"]["cidr"] == "192.0.2.128/25"
    assert _snap(tmp_path, run_dir)["authorisation"]["acknowledged"] == "192.0.2.0/24"
    for outside in ("198.51.100.0/24", "192.0.0.0/16"):    # outside or wider than the entry: run.json and record disagree
        _edit(run_dir / "run.json", lambda r, o=outside: _free(r, scanned=o))
        assert _snap(tmp_path, run_dir)["authorisation"] is None, outside        # "Not read", never the sentence beside it
    _edit(run_dir / "run.json", lambda r: (_free(r, scanned="192.0.2.0/24"), r["authorisation"].update(cidr="192.0.2.5/24")))
    a = _snap(tmp_path, run_dir)["authorisation"]                       # canonical forms: the same network reads as the same
    assert a["cidr"] == a["acknowledged"] == "192.0.2.0/24"
    _edit(run_dir / "run.json", lambda r: (_free(r, scanned="192.0.2.7/24"), r["authorisation"].update(cidr="192.0.2.0/24")))
    a = _snap(tmp_path, run_dir)["authorisation"]
    assert a["cidr"] == a["acknowledged"] == "192.0.2.0/24"
    for bad in (None, [], ["192.0.2.0/25", "192.0.2.128/25"], ["zz"], "192.0.2.0/24"):   # not exactly one range: unknown
        _edit(run_dir / "run.json", lambda r, bad=bad: r.update(ranges=bad))
        assert _snap(tmp_path, run_dir)["authorisation"] is None, bad
    assert "zz-user" in snap["authorisation"]["sentence"]           # the report cover's own words, not new ones
    assert "authorisation" not in lan_view(_snap(tmp_path, run_dir, lan=True))   # user and host stay off the LAN


def test_16_an_engagement_run_or_no_record_carries_none(tmp_path):
    run_dir, _ = ui_fixture.plant(tmp_path, "full")
    assert _snap(tmp_path, run_dir)["authorisation"] is None        # an engagement run: its approver is the engagement
    _edit(run_dir / "run.json", lambda r: r.update(authorisation=ACK))
    assert _snap(tmp_path, run_dir)["engagement"] is not None
    assert _snap(tmp_path, run_dir)["authorisation"] is None        # ... even beside an acknowledgement record
    _edit(run_dir / "run.json", lambda r: r.pop("authorisation"))
    _edit(run_dir / "run.json", lambda r: (r.pop("engagement", None), r.pop("authorisation", None)))
    assert _snap(tmp_path, run_dir)["authorisation"] is None        # a free run whose record is missing: unknown
    _edit(run_dir / "run.json", lambda r: r.update(authorisation="zz-not-a-record"))
    assert _snap(tmp_path, run_dir)["authorisation"] is None
    for bad in (None, "", "zz-not-a-network", 5):                    # no judged network: unknown, never the site's list
        _edit(run_dir / "run.json", lambda r, bad=bad: r.update(authorisation={**ACK, "cidr": bad}, ranges=["192.0.2.0/24"]))
        assert _snap(tmp_path, run_dir)["authorisation"] is None, bad


def test_8_the_scope_page_shows_the_why_only_when_the_feed_carries_it():
    js = (UI / "pages" / "scope.js").read_text()
    assert "const whys = sc.fragile_why && typeof sc.fragile_why === 'object' && !Array.isArray(sc.fragile_why) ? sc.fragile_why : null;" in js
    assert "<th>Kind</th>${whys ? '<th>Why fragile</th>' : ''}<th>Probes</th>" in js
    assert ("(whys ? `<td>${whyOf(v) ? `<details class=\"scp-why\"><summary>${esc(plainOf(v))}</summary><span class=\"small steel\">"
            "${esc(whyOf(v))}</span></details>` : '<span class=\"steel\">On the site\\'s fragile list</span>'}</td>` : '')") in js
    assert "[v.ip, ...(v.record?.ips || [])].find((i) => typeof whys[i] === 'string')" in js
    assert "<td>${esc(kindOf(v))}</td>${whyCell(v)}<td>" in js
    assert "if (e.target.closest('.scp-why')) { e.stopPropagation(); return; } const tr" in js   # a tap opens the reason, not the drawer
    assert "const onKey = (e) => { if (e.target.closest('.scp-why')) return; const tr" in js


# --- #16 on the page: settings.js run in node on fake feeds (the harness of tests/test_ui_settings_static.py) ---

import shutil  # noqa: E402
import subprocess  # noqa: E402

import pytest  # noqa: E402
import test_ui_settings_static as sts  # noqa: E402

SENTENCE = acktext.sentence(ACK)
FREE = {"sentence": SENTENCE, "free_run_hours": 8, "free_run_hours_recorded": True, "cidr": "192.0.2.0/24", "acknowledged": "192.0.2.0/24"}
PAGE_CASES = {
    "free run": {"engagement": {}, "authorisation": FREE, "siem": "none"},
    "free run, narrower range": {"engagement": {}, "authorisation": {**FREE, "cidr": "192.0.2.128/25"}, "siem": "none"},
    "free run, markup": {"engagement": {}, "authorisation": {**FREE, "cidr": "<i>zz</i>", "acknowledged": "<b>zz</b>",
                                                             "sentence": "<u>zz</u>"}, "siem": "none"},
    "free record beside an engagement id": {"engagement": {"id": "eng-1", "from": None, "to": None}, "authorisation": FREE,
                                            "siem": "none"},
    "free run, no record": {"engagement": {}, "authorisation": None, "siem": "none"},
    "free run, live": {"engagement": {}, "authorisation": FREE, "siem": "none", "__live": True},   # b10 words review a8d69fe4 MUST-3
    "free run, limit not recorded": {"engagement": {}, "authorisation": {**FREE, "free_run_hours_recorded": False}, "siem": "none"},   # NEXT 236
}
OUT = """  out[name] = { authority: row('Authority'), approved: row('Approved by'), window: row('Window'), only: row('This scan'), scansOnly: row('Scans run only'),
                windowTile: tile('approved scan window'), freeTile: tile("scan window · this free run's limit 8 h"),
                oldTile: tile('scan window · a free run now stops after 8 h (limit at the time not recorded)') };"""


@sts.needs_node
def test_16_settings_shows_a_free_run_authority_and_only_then(tmp_path):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    start = sts.HARNESS.index("  out[name] = {")
    harness_src = sts.HARNESS[:start] + OUT + sts.HARNESS[sts.HARNESS.index("\n}\nconsole.log", start):]
    assert harness_src.count("phase: { live: false }") == 1
    harness_src = harness_src.replace("phase: { live: false }", "phase: { live: Boolean(m.__live) }")
    page, harness = tmp_path / "settings.mjs", tmp_path / "harness.mjs"
    shutil.copyfile(sts.ST, page)
    harness.write_text(harness_src)
    path, env = sts.NODE
    r = subprocess.run([path, str(harness), page.as_uri(), json.dumps(PAGE_CASES)], env=env, capture_output=True, text=True,
                       timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["free run"] == {"authority": SENTENCE, "approved": None, "window": "None set: this free run's limit is 8 hours",
                               "only": "Ran only on 192.0.2.0/24, the network acknowledged, for 8 hours at most",
                               "scansOnly": None, "windowTile": None, "freeTile": "None set", "oldTile": None}
    # b10 words review a8d69fe4 MUST-3: the row is the shown run's own range ("This scan"), in the present tense while it runs
    # NEXT 236: an older run's record has no limit: today's, said as such, never as the run's own
    o = out["free run, limit not recorded"]
    assert o["window"] == "None set: a free run now stops after 8 hours (the limit at the time was not recorded)", o
    assert o["only"] == "Ran only on 192.0.2.0/24, the network acknowledged; the limit at the time was not recorded", o
    assert o["freeTile"] is None and o["oldTile"] == "None set", o
    assert out["free run, live"]["only"] == "Running only on 192.0.2.0/24, the network acknowledged, for 8 hours at most", out["free run, live"]
    assert out["free run, narrower range"]["only"] == "Ran only on 192.0.2.128/25, inside the acknowledged 192.0.2.0/24, for 8 hours at most"
    m = out["free run, markup"]                                       # every carried value is escaped (the harness strips tags)
    assert m["authority"] == "&lt;u&gt;zz&lt;/u&gt;" and "&lt;i&gt;zz&lt;/i&gt;" in m["only"] and "&lt;b&gt;zz&lt;/b&gt;" in m["only"]
    for case in ("free record beside an engagement id", "free run, no record"):    # never the free words without its record
        o = out[case]
        assert o["authority"] is None and o["freeTile"] is None, (case, o)
        assert o["approved"] == "Not read" and o["window"] == "Not read" and o["windowTile"] == "Not read", (case, o)
        # MUST-2: an unread window is never called "this window" or an approved one (a free run has none)
        assert o["scansOnly"] == "Only within what was approved, on the networks listed here", (case, o)


def test_16_the_feed_passes_only_the_exact_record():
    js = (UI / "feed.js").read_text()
    assert ("const authOf = (snap) => { const a = snap.authorisation; return a && typeof a === 'object' && typeof a.sentence === 'string' && a.sentence\n"
            "  && Number.isInteger(a.free_run_hours) && a.free_run_hours > 0 && typeof a.cidr === 'string' && a.cidr && typeof a.acknowledged === 'string' && a.acknowledged\n"
            "  ? { sentence: a.sentence, free_run_hours: a.free_run_hours, free_run_hours_recorded: a.free_run_hours_recorded === true, cidr: a.cidr, acknowledged: a.acknowledged } : null; };") in js
    assert "    authorisation: authOf(snap)," in js and "    meta.authorisation = authOf(snap);" in js
    st = (UI / "pages" / "settings.js").read_text()
    assert "const free = !eng.id && m.authorisation ? m.authorisation : null;" in st
    assert "row('Authority', esc(free.sentence))" in st


# --- #8 on the page (pen follow-up b): scope.js run in node on fake feeds, a merged device's reason found by any address ---

SCOPE_HARNESS = r"""
const [, , page, casesJson] = process.argv;
globalThis.document = { createElement: () => ({ remove() {} }), head: { appendChild() {} } };
const { mount } = await import(page);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const text = (h) => h.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
const out = {};
for (const [name, c] of Object.entries(JSON.parse(casesJson))) {
  const devs = c.devices.map((d) => ({ service: 'lan', ports: [], ...d }));
  const feed = { meta: { scope_known: true, scope: c.scope, run: {} }, state: { phase: { live: false }, stages: [], run: { state: 'done' } },
                 devices: () => devs, on: () => () => {} };
  const host = { innerHTML: '', addEventListener() {}, removeEventListener() {}, querySelectorAll() { return []; } };
  const ctx = { lan: false, openDevice() {}, ui: { esc, fmt: String, fmtTime: () => '', nameOf: (d) => d.id, roleLabel: () => 'Not identified yet' } };
  mount(host, feed, ctx).destroy();
  const h = host.innerHTML, t = h.indexOf('<table class="t scp-t">');
  const rows = t < 0 ? null : h.slice(t, h.indexOf('</table>', t)).split('</tr>').slice(0, -1).map((r) => r.split(/<\/t[hd]>/).slice(0, -1).map(text));
  out[name] = rows;
}
console.log(JSON.stringify(out));
"""

MERGED = {"id": "192.0.2.200", "ip": "192.0.2.200", "fragile": True, "record": {"ips": ["192.0.2.200", "192.0.2.201"]}}
LISTED = {"id": "192.0.2.210", "ip": "192.0.2.210", "fragile": True, "record": {"ips": ["192.0.2.210"]}, "role": "unknown",
          "vendor": "Example <Networks>"}
PRIV = {"id": "192.0.2.211", "ip": "192.0.2.211", "fragile": True, "record": {"ips": ["192.0.2.211"]}, "role": "unknown",
        "vendor": "Private MAC (randomized)"}
UNK = {"id": "192.0.2.212", "ip": "192.0.2.212", "fragile": True, "record": {"ips": ["192.0.2.212"]}, "vendor": "Unknown vendor"}
NAMED = {"id": "192.0.2.220", "ip": "192.0.2.220", "fragile": True, "record": {"ips": ["192.0.2.220"]}, "role": "camera",
         "vendor": "Example Cameras"}
BGP = {"id": "192.0.2.230", "ip": "192.0.2.230", "fragile": True, "record": {"ips": ["192.0.2.230"]}}
NETM = {"id": "192.0.2.231", "ip": "192.0.2.231", "fragile": True, "record": {"ips": ["192.0.2.231"]}}
SCOPE_CASES = {
    "why by the second address": {"devices": [MERGED, LISTED], "scope": {
        "allow": ["192.0.2.0/24"], "deny": [], "fragile": ["192.0.2.210/32", "192.0.2.201/32"],
        "fragile_why": {"192.0.2.201": "TCP 554 open"}, "fragile_sig": {"192.0.2.201": "camera-ports"}}},
    "plain words": {"devices": [NAMED, BGP, NETM], "scope": {
        "allow": ["192.0.2.0/24"], "deny": [], "fragile": ["192.0.2.220/32", "192.0.2.230/32", "192.0.2.231/32"],
        "fragile_why": {"192.0.2.220": "zz", "192.0.2.230": "TCP 179 open", "192.0.2.231": "zz-maker"},
        "fragile_sig": {"192.0.2.220": "site-own-sig", "192.0.2.230": "network-bgp", "192.0.2.231": "network-maker"}}},
    "markup in a why": {"devices": [MERGED], "scope": {
        "allow": ["192.0.2.0/24"], "deny": [], "fragile": ["192.0.2.200/32"], "fragile_why": {"192.0.2.200": "<i>zz</i>"}}},
    "no map": {"devices": [MERGED, LISTED], "scope": {
        "allow": ["192.0.2.0/24"], "deny": [], "fragile": ["192.0.2.210/32", "192.0.2.201/32"], "fragile_why": None}},
    "no maker": {"devices": [PRIV, UNK], "scope": {
        "allow": ["192.0.2.0/24"], "deny": [], "fragile": ["192.0.2.211/32", "192.0.2.212/32"], "fragile_why": None}},
}


@sts.needs_node
def test_8_scope_page_finds_the_why_by_any_address_and_draws_no_column_without_the_map(tmp_path):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    page, harness = tmp_path / "scope.mjs", tmp_path / "harness.mjs"
    shutil.copyfile(UI / "pages" / "scope.js", page)
    harness.write_text(SCOPE_HARNESS)
    path, env = sts.NODE
    r = subprocess.run([path, str(harness), page.as_uri(), json.dumps(SCOPE_CASES)], env=env, capture_output=True, text=True,
                       timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["why by the second address"] == [["Device", "Kind", "Why fragile", "Probes"],
                                                ["192.0.2.200", "Not identified yet", "Looks like a camera or recorderTCP 554 open", "Ports only"],
                                                ["192.0.2.210", "Network card by Example &lt;Networks&gt;", "On the site's fragile list", "Ports only"]]
    assert out["markup in a why"][1][2] == "Judged fragile by the scanner&lt;i&gt;zz&lt;/i&gt;"     # no signature sent: the plain fallback (cell text: summary + reason)
    assert out["no map"] == [["Device", "Kind", "Probes"], ["192.0.2.200", "Not identified yet", "Ports only"],
                             ["192.0.2.210", "Network card by Example &lt;Networks&gt;", "Ports only"]]
    pw = out["plain words"]
    assert pw[1][1:3] == ["Not identified yet", "Judged fragile by the scannerzz"]   # a known role keeps its label; a site's own signature
    assert pw[2][2] == "Looks like a routerTCP 179 open" and pw[3][2] == "Looks like network equipmentzz-maker"
    assert [r[1] for r in out["no maker"][1:]] == ["Not identified yet", "Not identified yet"]   # review 322dc82b MUST 1: no maker named


def test_25_every_shipped_fragile_signature_has_plain_words():
    import re
    import yaml
    js = (UI / "pages" / "scope.js").read_text()
    words = re.findall(r"\['([a-z-]+)', '([^']+)'\]", js[js.index("const SIG_WORDS = ["):js.index("]];", js.index("const SIG_WORDS = [")) + 2])
    assert len(words) == 13
    ids = [f["id"] for f in yaml.safe_load((Path(__file__).resolve().parents[1] / "config" / "rules.yml").read_text())["fragile"]]
    first = {sid: next((w for pre, w in words if sid == pre or sid.startswith(f"{pre}-")), None) for sid in ids}
    assert all(first.values()), first
    assert first["embedded-ttl"] == "Answers ping like a router or small device" and first["network-bgp"] == "Looks like a router"   # longer ids first
    assert first["network-maker"] == "Looks like network equipment" and first["embedded-telnet"] == "Looks like a small embedded device"
    # review 322dc82b SHOULD 3: a re-render keeps an opened reason open (by the row's device id)
    assert "const open = [...host.querySelectorAll('.scp-why[open]')].map((d) => d.closest('tr[data-dev]')?.dataset.dev).filter(Boolean);" in js
    assert "if (open.includes(tr.dataset.dev)) tr.querySelector('.scp-why')?.setAttribute('open', '');" in js


# --- the fragile CVE rows (pen 28 Nov, review f6a9506a FOLLOW-UP): frame.js's fragileCves, lifted from the source, run in node ---

FRAG_HARNESS = r"""
const [, , src, lan, casesJson, modelUri] = process.argv;
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
// NEXT 259 (r3 NIT 2): the level, the row's own word and the number beside it are model.js's own; the mark shows its word
globalThis.document = { querySelector: () => null };   // model.js reads one meta tag at load
const { levelOf, rowWord, cvssBeside } = await import(modelUri);
const sevMark = (l, w) => `[${l}: ${w}]`, kevTag = () => '[KEV]';
// hunt 29 Nov: each row's line is frame.js cveLine (the plain title, note 2 item 2), taken from the file with the rows' code
const model = { cvePlainTitle: (id) => (id === 'CVE-2000-0001' ? 'A <b>bad</b> one' : `Plain ${id}`), productName: (p) => p?.product || '' };
const portOf = () => undefined;
const productOf = (v, r) => (r.port === 80 ? '' : r.port === 1 ? '<b>p</b>' : 'ExampleD 1.0'), portText = (p) => String(p);
const conf = (r) => `<span class="conf">${r.tier || 'Likely'}</span>`;
const LAN = lan === 'lan';
const fragileCves = eval(`(() => { ${src}; return fragileCves; })()`);
const text = (h) => h.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
const out = {};
for (const [name, rows] of Object.entries(JSON.parse(casesJson))) { const h = fragileCves({}, rows); out[name] = { html: h, text: text(h) }; }
console.log(JSON.stringify(out));
"""
FRAG_ROWS = {"two": [{"cve": "CVE-2000-0001", "cvss": 9.8, "kev": True, "port": 22, "tier": "Confirmed"},
                     {"cve": "CVE-2000-0002", "cvss": 5.0, "port": 80}],
             "none": [], "markup": [{"cve": "<i>x</i>", "cvss": 5.0, "port": 1}],
             "zero": [{"cve": "CVE-2099-0490", "cvss": 0.0, "kev": True, "port": 22}, {"cve": "CVE-2099-0491", "cvss": None, "port": 22}]}


def _frag(tmp_path, lan):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    js = (UI / "frame.js").read_text()
    start = js.index("const FRAGILE_CVE_WHY = ")
    line = js[js.index("const cveLine = "):js.index("\n", js.index("const cveLine = "))]
    src = line + "\n" + js[start:js.index("\n", js.index("const fragileCves = ", start))]
    harness = tmp_path / "frag.mjs"
    harness.write_text(FRAG_HARNESS)
    path, env = sts.NODE
    r = subprocess.run([path, str(harness), src, lan, json.dumps(FRAG_ROWS), (UI / "model.js").as_uri()], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


WHY = ("This device is marked fragile (on the site's fragile list or judged fragile by the scanner), and this console sends a "
       "fragile address no version probe. These match a software version read another way: on another address merged into "
       "this device, in an imported scan, or before the address was marked fragile.")


@sts.needs_node
def test_fragile_device_cve_rows_are_listed_marked_on_a_fragile_device(tmp_path):
    out = _frag(tmp_path, "analyst")
    t = out["two"]["text"]
    assert t.startswith(f"Known vulnerabilities on a fragile device (2) {WHY} ")
    assert "not from a probe" not in t.lower()                                  # review f83247c0 MUST 1: not always true
    assert "Confirmed On a fragile device · ExampleD 1.0 on port 22" in t       # SHOULD 2: the row's own confidence word kept
    assert "Likely On a fragile device · port 80" in t                          # NIT: no product, no bare "· on port"
    assert "[critical: Critical] CVE-2000-0001 CVSS 9.8 of 10 [KEV]" in t and "A &lt;b&gt;bad&lt;/b&gt; one" in out["two"]["html"]
    assert "[medium: Medium] CVE-2000-0002 CVSS 5.0" in t and "Plain CVE-2000-0002" in t   # hunt 29 Nov: every row has its plain line
    assert out["none"]["html"] == ""                                                        # no rows: no heading
    z = out["zero"]["text"]                                                                  # NEXT 259: a 0.0 row and a null row
    assert "[unknown: CVSS 0.0: no impact rated] CVE-2099-0490 [KEV]" in z and "[unknown: No score] CVE-2099-0491 Plain" in z
    assert "of 10" not in z                                                                  # no number beside either word
    assert "&lt;i&gt;x&lt;/i&gt;" in out["markup"]["html"] and "<i>" not in out["markup"]["html"]
    assert "&lt;b&gt;p&lt;/b&gt; on port" in out["markup"]["html"] and "<b>p" not in out["markup"]["html"]


@sts.needs_node
def test_fragile_device_cve_source_words_are_the_analysts_only(tmp_path):
    out = _frag(tmp_path, "lan")
    t = out["two"]["text"]
    assert t.startswith("Known vulnerabilities on a fragile device (2) [critical: Critical] CVE-2000-0001")   # the mark stays, no source line
    assert "fragile list" not in t and "imported scan" not in t and t.count("On a fragile device ·") == 2


def test_fragile_device_drawer_lists_them_and_marks_its_possible_rows():
    js = (UI / "frame.js").read_text()
    od = js[js.index("function openDevice(id) {"):js.index("\n}\n", js.index("function openDevice(id) {"))]
    assert od.count("${st === 'fragile' ? fragileCves(v, rows) : ''}") == 1
    assert od.index("${st === 'done' ? `<h3>Known vulnerabilities (") < od.index("fragileCves(v, rows)") < od.index("${v.possible.length ? `<h3>Possible")
    assert "<span class=\"conf\">Possible${st === 'fragile' ? ' · on a fragile device' : ''}</span>" in od
    # 3f2002ba NIT; VULN-ACCURACY-29N merge (3c2c6260): the possible row's reason comes first, so "port" reads lower case
    assert "${esc(model.POSSIBLE_WHY[model.possibleWhy(r)])} · ${productOf(v, r) ? `${esc(productOf(v, r))} on port` : 'port'} <span class=\"mono\">${portText(r.port)}</span>" in od
    # 18de2fce NIT (pen order): a done device's row whose port has no product (not in its port list) reads "· port 22" too
    assert "${conf(r)}<span class=\"muted\" style=\"font-size:var(--fs-xs)\">· ${productOf(v, r) ? `${esc(productOf(v, r))} on port` : 'port'} <span class=\"mono\">${portText(r.port)}</span>" in od
    assert "${esc(productOf(v, r))} on port <span" not in js                              # no bare "· on port N" left
    assert js.count("fragileCves") == 2 and js.count("const fragileCves = (v, rows) =>") == 1   # defined once, drawn once


# --- sweep 2 #26: the drawer chip agrees with the Type row (chipWord lifted from frame.js, run in node) ---

CHIP_HARNESS = r"""
const [, , src] = process.argv;
const ONE = { iot: 'Printer or camera', server: 'Server', unknown: 'Device not identified yet' };
const LABEL = { camera: 'Camera or video recorder', printer: 'Printer', linux: 'Linux server' };
const classOf = (v) => ({ camera: 'iot', printer: 'iot', linux: 'server' })[v.role] || 'unknown';
const clsOf = (id) => ({ one: ONE[id] });
const roleLabel = (v) => (v.role_label && v.role_label !== v.role ? v.role_label : LABEL[v.role] || 'Not identified yet');
const chipWord = eval(`(() => { ${src}; return chipWord; })()`);
console.log(JSON.stringify([{ role: 'camera' }, { role: 'printer' }, { role: 'printer', role_label: 'Office printer' }, { role: 'linux' },
  { role: 'unknown' }, {}].map(chipWord)));
"""


@sts.needs_node
def test_26_the_drawer_chip_names_a_printer_or_camera_by_its_own_type(tmp_path):
    if sts.NODE is None:
        pytest.fail(f"a node was found but does not run:\n{sts.NODE_BROKEN}")
    js = (UI / "frame.js").read_text()
    start = js.index("const chipWord = ")
    src = js[start:js.index("\n", start)]
    assert "<div class=\"chip\">${svgIcon(classOf(v))}${esc(chipWord(v))}${v.role_provisional" in js and js.count("chipWord") == 2   # defined once, used once
    harness = tmp_path / "chip.mjs"
    harness.write_text(CHIP_HARNESS)
    path, env = sts.NODE
    r = subprocess.run([path, str(harness), src], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == [
        "Camera or video recorder", "Printer", "Office printer",       # the Type row's own word
        "Server", "Device not identified yet", "Device not identified yet"]   # other classes keep the class word
