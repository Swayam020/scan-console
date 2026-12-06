"""B9 item 6 (Swayam 29 Nov 22:40, "When a scan starts"; pen 29 Nov option c). During a new scan the screens show the new run's
facts; anything from an earlier run is labelled as such. Display only: the engine, the guard and the classify path are untouched,
and the fragile protection never changes (a device left alone stays left alone; only the words say why).
(a) Home's network card while that network has a run going: the main line is "Scanning now: figures when this scan finishes"; the
    old figures stay, dimmed, under "Last finished scan (before this one)"; a Stop out says the hold's word instead; no run going:
    today's card.
(b) Map and Live: beside "Left alone", why: the scanner judges its fragile devices fresh in each run, after that run's port listing
    (scanengine/pipeline.py _hand_off; from the open ports, the ping reply and the network card's maker), so they read "judged
    fragile by this scan"; a device on the site's own
    fragile list (scope.fragile, the one list known before the run) reads "on the site's fragile list"."""
import json
import subprocess

import pytest
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_safety_next201_history_rereads_on_stop_node import SLOT_IMPORT, UI
from test_uip_home_words_node import HARNESS


def _node(tmp_path, script, *args):
    path, env = NODE if NODE else (None, None)
    if path is None:
        pytest.fail(f"node is needed for this test: {NODE_BROKEN}")
    (tmp_path / "h.mjs").write_text(script)
    r = subprocess.run([path, str(tmp_path / "h.mjs"), *args], capture_output=True, text=True, env=env, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


# ---- (a) Home ----------------------------------------------------------------------------------------------------------------
CARD = HARNESS.replace(
    "const sites = c.ends.map((e, i) => ({ site: `s${i}`, display_name: `Net ${i}`, runs: [run(`r${i}`, e)] }));",
    "const sites = c.ends.map((e, i) => ({ site: `s${i}`, display_name: `Net ${i}`, runs: [...(c.going ? [run(`n${i}`, 'running')] : []), run(`r${i}`, e)] }));",
).replace(
    "const head = host.innerHTML",
    "const card = host.innerHTML.match(/<section class=\"hm-card[^\"]*\" data-site=\"s0\">([\\s\\S]*?)<\\/section>/);\n"
    "console.log(JSON.stringify({ card: card ? card[0] : null })); page.destroy(); process.exit(0);\nconst head = host.innerHTML",
)
assert CARD.count("c.going") == 1 and CARD.count("process.exit(0)") == 1


def _card(tmp_path, **kw):
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for f in ("pages/home.js", "pages/where.js", "catalog.js"):
        (root / f).write_text((UI / f).read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    assert unc.count(SLOT_IMPORT) == 1
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "pages/plan.js").write_text("export const buildPlan = () => [];\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    out = _node(tmp_path, CARD, root.as_uri(), json.dumps({"ends": ["done"], "m": 3, **kw}))
    assert out["card"], out
    return out["card"]


NOW = "Scanning now: figures when this scan finishes"
BEFORE = "Last finished scan (before this one)"
from test_uip_home_a5_strip_node import HARNESS as A5, _run as _a5_run  # noqa: E402


@needs_node
def test_a_home_card_while_a_scan_runs_leads_with_the_new_run_and_dims_the_old_figures(tmp_path):
    card = _card(tmp_path, going=True)
    assert card.startswith('<section class="hm-card hm-going" data-site="s0">')
    assert f'<p class="hm-now">{NOW}</p>' in card
    prev = card[card.index('<div class="hm-prev">'):]
    assert prev.startswith(f'<div class="hm-prev"><p class="hm-prev-h">{BEFORE}</p>')
    assert '<div class="hm-nums">' in prev and card.index(NOW) < card.index(BEFORE)        # the old figures only under their heading


@needs_node
def test_a_home_card_with_no_run_going_is_todays_card(tmp_path):
    card = _card(tmp_path)
    assert card.startswith('<section class="hm-card" data-site="s0">') and NOW not in card and BEFORE not in card and "hm-prev" not in card


@needs_node
def test_a_home_card_under_a_stop_never_says_scanning_now(tmp_path):
    """SAFETY (A5 strip rule): a Stop out says the Stop's word, never "Scanning now"; the old figures stay under their heading."""
    card = _card(tmp_path, going=True, stopping=True)
    assert NOW not in card and BEFORE in card and '<p class="hm-now">Stopping…</p>' in card              # review NIT-8: the Stop's word


def test_a_home_css_dims_the_old_figures():
    css = (UI / "pages/home.css").read_text()
    assert ".pg-home .hm-going .hm-prev { opacity: .6; }" in css
    assert ".pg-home .hm-now {" in css and ".pg-home .hm-prev-h {" in css


# ---- (b) the fragile reason --------------------------------------------------------------------------------------------------
LINE = r"""
const [, , root, caseJson] = process.argv;
const c = JSON.parse(caseJson);
globalThis.document = { querySelector: () => null };
const { fragileLine } = await import(root + '/model.js');
const devs = c.ips.map((ip) => ({ ip, record: { ips: [ip] } }));
console.log(JSON.stringify({ line: fragileLine(c.scope, devs) }));
"""

SCAN = "judged fragile by this scan"
SITE = "on the site's fragile list"


def _line(tmp_path, scope, ips):
    return _node(tmp_path, LINE, UI.as_uri(), json.dumps({"scope": scope, "ips": ips}))["line"]


@needs_node
@pytest.mark.parametrize("scope, ips, want", [
    ({"fragile": ["192.0.2.5/32", "192.0.2.6/32"], "fragile_why": {"192.0.2.5": "TCP 80 open", "192.0.2.6": "TCP 23 open"},
      "fragile_sig": {"192.0.2.5": "printer", "192.0.2.6": "embedded-telnet"}}, ["192.0.2.5", "192.0.2.6"], SCAN),
    ({"fragile": ["192.0.2.0/30"], "fragile_why": {}, "fragile_sig": {}}, ["192.0.2.1"], SITE),
    ({"fragile": ["192.0.2.0/30", "192.0.2.9/32"], "fragile_why": {"192.0.2.9": "TCP 80 open"}, "fragile_sig": {"192.0.2.9": "printer"}},
     ["192.0.2.1", "192.0.2.2", "192.0.2.9"], f"1 {SCAN} · 2 {SITE}"),
    ({"fragile": ["192.0.2.9/32"], "fragile_why": {"192.0.2.9": "classification failed: X"}, "fragile_sig": {"192.0.2.9": "classification-failed"}},
     ["192.0.2.9"], "to be safe: this scan could not judge it"),
    ({"fragile": ["192.0.2.8/32", "192.0.2.9/32"], "fragile_why": {"192.0.2.8": "classification failed: X", "192.0.2.9": "classification failed: X"},
      "fragile_sig": {"192.0.2.8": "classification-failed", "192.0.2.9": "classification-failed"}}, ["192.0.2.8", "192.0.2.9"],
     "to be safe: this scan could not judge them"),
    ({"fragile": ["192.0.2.8/32", "192.0.2.9/32"], "fragile_why": {"192.0.2.8": "classification failed: X", "192.0.2.9": "TCP 80 open"},
      "fragile_sig": {"192.0.2.8": "classification-failed", "192.0.2.9": "printer"}}, ["192.0.2.8", "192.0.2.9"],
     f"1 {SCAN} · 1 left alone to be safe (not judged)"),
    ({"fragile": [], "fragile_why": {}, "fragile_sig": {}}, ["192.0.2.9"], "fragile, not probed"),
    ({"fragile": ["192.0.2.9/32"]}, ["192.0.2.9"], None),              # no reasons in the feed (the LAN view, an older console)
    ({"fragile": [], "fragile_why": {}, "fragile_sig": {}}, [], None),  # none left alone: nothing to say
], ids=["scan", "site", "both", "fallback", "fallback-two", "safe-and-scan", "unexplained", "no-reasons", "none"])
def test_b_fragile_line_says_why_from_this_run(tmp_path, scope, ips, want):
    assert _line(tmp_path, scope, ips) == want


def test_b_live_and_map_say_the_reason_beside_left_alone():
    live = (UI / "dash/atlas/main.js").read_text()
    assert ("const fragWhy = M.fragileLine(feed.meta.scope, all.filter((r) => r.status === 'fragile').map((r) => r.v));" in live)
    assert "num(nFrag, 'left alone', `${fragWhy ?? 'fragile, not probed'}${fragFinding" in live
    mp = (UI / "pages/map.js").read_text()
    assert "const fragWhy = by.fragile ? M.fragileLine(feed.meta.scope, all.filter((r) => r.status === 'fragile').map((r) => r.v)) : null;" in mp
    assert "${x.k === 'fragile' && fragWhy ? `<small class=\"mp-why\">${esc(fragWhy)}</small>` : ''}" in mp
    assert ".mp-legend li .mp-why {" in (UI / "pages/map.css").read_text()


# ---- ui-4's honesty sweep item 11 (pen 29 Nov): Home's "Nothing to fix" never covers the fragile devices left alone ----------
HEAD = HARNESS.replace(
    "findings: [], notes: [], devices: new Map(), coverage: [] }",
    "findings: [], notes: [], devices: new Map((c.frag || []).map((f, i) => [`d${i}`, { id: `d${i}`, fragile: f, vulns: [], ports: [{ port: 22, product: 'OpenSSH' }] }])), coverage: [] }",
).replace(
    "const head = host.innerHTML",
    "const h1 = host.innerHTML.match(/<h1 class=\"hm-h\">([\\s\\S]*?)<\\/h1>/);\n"
    "const att = host.innerHTML.match(/<p class=\"steel\">((?:Nothing to fix|No device was checked)[^<]*)<\\/p>/);\n"
    "console.log(JSON.stringify({ h1: h1 ? h1[1].replace(/<[^>]+>/g, '') : null, att: att ? att[1] : null })); page.destroy(); process.exit(0);\nconst head = host.innerHTML",
)
assert HEAD.count("c.frag") == 1 and HEAD.count("process.exit(0)") == 1


def _h1(tmp_path, **kw):
    root = tmp_path / "ui"
    (root / "pages").mkdir(parents=True)
    for f in ("pages/home.js", "pages/where.js", "catalog.js"):
        (root / f).write_text((UI / f).read_text())
    unc = (UI / "pages/unconfirmed.js").read_text()
    (root / "pages/unconfirmed.js").write_text(unc.replace(SLOT_IMPORT, "import('./stopslot.js')"))
    (root / "pages/stopslot.js").write_text("export const stopSlot = () => globalThis.__slot();\n")
    (root / "pages/plan.js").write_text("export const buildPlan = () => [];\n")
    (root / "net.js").write_text("export const getJSON = (url) => globalThis.__get(url);\n")
    (root / "feed.js").write_text("export const createFeed = ({ snapshot }) => ({ state: snapshot.state, meta: { stop_unconfirmed: snapshot.mark } });\n")
    (root / "package.json").write_text('{"type":"module"}')
    return _node(tmp_path, HEAD, root.as_uri(), json.dumps({"ends": ["done"], **kw}))


@needs_node
@pytest.mark.parametrize("frag, end, want", [
    ([False] * 5, "done", "Nothing to fix was found."),
    ([False] * 5 + [True] * 17, "done", "Nothing to fix on the 5 devices checked; 17 fragile devices were left alone."),
    ([False] + [True], "done", "Nothing to fix on the 1 device checked; 1 fragile device was left alone."),
    ([True] * 3, "done", "No device was checked for problems; 3 fragile devices were left alone."),
    ([False] * 5 + [True] * 2, "stopped", "Nothing to fix on the 5 devices checked; 2 fragile devices were left alone."),
], ids=["no-fragile", "fragile", "one-each", "all-fragile", "stopped"])
def test_home_nothing_to_fix_never_covers_fragile_devices(tmp_path, frag, end, want):
    out = _h1(tmp_path, frag=frag, ends=[end])
    assert out["h1"] == want
    # review 245bb919 NIT-7: the Fix first column says the same, never "Nothing to fix in this scan." over fragile devices
    assert out["att"] == (want if any(frag) else "Nothing to fix in this scan.")


@needs_node
def test_a_the_run_being_stopped_is_never_called_an_earlier_scan(tmp_path, monkeypatch):
    """review 245bb919 MUST-1 (SAFETY A5): the Stop's POST is out and the re-read lists the run being stopped as stopped; it is the
    newest "finished" run itself, so the card says the Stop's word and never puts that run under "before this one"."""
    import test_uip_home_a5_strip_node as a5
    hook = "snap('stopping'); out.stoppingCard = cardEnd();"
    assert A5.count(hook) == 1
    monkeypatch.setattr(a5, "HARNESS", A5.replace(hook, hook + " out.stopCard = (host.innerHTML.match(/<section class=\"hm-card[^\"]*\" data-site=\"lab\">[\\s\\S]*?<\\/section>/) || [''])[0];"))
    out = _a5_run(tmp_path, "walk")
    card = out["stopCard"]
    assert '<p class="hm-now">Stopping…</p>' in card and "before this one" not in card and "hm-prev" not in card and "hm-going" not in card
